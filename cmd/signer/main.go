// Command signer is the external signing service: it holds the CA key and the
// policy, and issues ephemeral SSH certificates to mTLS-authenticated brokers.
// The broker never holds the CA key; it sends an intent and receives the signed
// certificate.
//
// The service core is a signer.Local exposed over HTTP+mTLS, with its own
// issuance log (audit independent of the broker).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/luisgf/infrabroker/internal/audit"
	"github.com/luisgf/infrabroker/internal/auth"
	"github.com/luisgf/infrabroker/internal/ca"
	"github.com/luisgf/infrabroker/internal/confcheck"
	"github.com/luisgf/infrabroker/internal/httpserve"
	"github.com/luisgf/infrabroker/internal/k8s"
	"github.com/luisgf/infrabroker/internal/monitor"
	"github.com/luisgf/infrabroker/internal/oauth"
	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/redact"
	"github.com/luisgf/infrabroker/internal/sealed"
	"github.com/luisgf/infrabroker/internal/signer"
	"github.com/luisgf/infrabroker/internal/statedb"
	"github.com/luisgf/infrabroker/internal/version"
)

// Config is the signing service configuration.
type Config struct {
	Listen string `json:"listen"` // e.g. ":9443"

	// mTLS: presents server_cert and requires clients signed by client_ca.
	ServerCert string `json:"server_cert"`
	ServerKey  string `json:"server_key"`
	ClientCA   string `json:"client_ca"` // CA that signs authorised brokers

	// RequirePQTLS makes the signer accept only the post-quantum hybrid TLS key
	// exchange (X25519MLKEM768 and the other ML-KEM hybrids): a client without
	// one fails the handshake. Off by default, which keeps accepting classical
	// clients (our own always negotiate the hybrid) and logs once per caller
	// that negotiates a classical one. Refuses to start with GODEBUG=tlsmlkem=0
	// (#878). Hot-reloadable: a reload applies it to new handshakes, in both
	// directions, and refuses a reload that turns it on under tlsmlkem=0 (#886).
	RequirePQTLS bool `json:"require_pq_tls,omitempty"`

	// CA key custody.
	// ca_key: legacy path to a PEM CA key (backward compatible).
	// ca_keys: per-group CA key overrides.  The reserved key "_default"
	// overrides ca_key when present.  See CAKeyConfig for the three supported
	// backends: "pem" (local key file — lab/dev, the signer logs a warning),
	// "akv" (Azure Key Vault — the key never leaves the vault; RSA/EC only) and
	// "agent" (ssh-agent — a YubiKey PIV slot / SoftHSM / TPM; the signer holds
	// no key bytes and supports Ed25519).
	CAKey  string                    `json:"ca_key"`
	CAKeys map[string]ca.CAKeyConfig `json:"ca_keys,omitempty"`

	// Issuance audit log (independent of the broker).
	AuditLog string `json:"audit_log"`
	AuditKey string `json:"audit_key"`

	// AuditPQKey: optional path to a 32-byte ML-DSA-65 seed (`init` writes
	// pki/signer_audit_pq.seed). When set, the audit log gets periodic hybrid
	// checkpoints over its chain head, signed with BOTH the Ed25519 audit_key and
	// this key, in `<audit_log>.checkpoints`, so a future forger of Ed25519 cannot
	// rewrite checkpointed history (#866). Empty = Ed25519 only, as before.
	// Read at startup.
	AuditPQKey string `json:"audit_pq_key,omitempty"`
	// AuditCheckpointEntries: records between two checkpoints (default 1000).
	AuditCheckpointEntries int `json:"audit_checkpoint_entries,omitempty"`
	// AuditCheckpointSeconds: no record stays uncovered longer than this after
	// the previous checkpoint, even if the log then goes quiet (default 900 =
	// 15 min). Signed into every checkpoint: `audit verify --pq-key` fails an
	// uncovered tail once this plus a 2-minute grace has passed.
	AuditCheckpointSeconds int `json:"audit_checkpoint_seconds,omitempty"`

	// AuditFailMode governs what happens when the audit log cannot be written.
	// "closed" (default): the action being audited is denied — no signed audit
	// record, no certificate. "open": log the error, count the metric, and
	// proceed (the pre-2.0 behaviour). Empty = "closed".
	AuditFailMode string `json:"audit_fail_mode,omitempty"`

	// MaxTTLSeconds: global cap when the host policy does not set one.
	MaxTTLSeconds int `json:"max_ttl_seconds"`

	// AutoReloadSeconds: if > 0, the signer polls signer.json's mtime every N
	// seconds and hot-reloads on change — same validated, atomic path as SIGHUP /
	// POST /v1/reload, so a transiently-invalid in-progress save is rejected and
	// the previous good state is kept. 0 or absent = disabled (default).
	AutoReloadSeconds int `json:"auto_reload_seconds,omitempty"`

	// SignRateLimitPerMin caps POST /v1/sign requests per authenticated client
	// CN per minute (token bucket: burst up to the cap, continuous refill).
	// Keyed on the mTLS peer CN — not on_behalf_of — and enforced before body
	// parsing; excess requests get 429 with a Retry-After hint. The same per-CN
	// bucket also caps how many authorisation denials on the admin endpoints
	// (/v1/reload, policy read/mutation, grants) a non-admin CN can get audited
	// per minute (#464): the excess gets 429 and is not audited. Hot-reloadable.
	// 0 or absent = disabled (backward compatible).
	SignRateLimitPerMin int `json:"sign_rate_limit_per_min,omitempty"`

	// MonitorListen: optional plain-HTTP monitoring listener serving /healthz
	// (liveness), /readyz (readiness: 503 until the main listener binds and
	// during drain) and /metrics (Prometheus text format). No authentication —
	// bind to localhost or a private scrape interface. Empty = disabled.
	MonitorListen string `json:"monitor_listen,omitempty"`

	// Redact enables secret redaction on the signer's audit log free-text
	// fields. Absent = the built-in default patterns (#400: a compromised
	// broker can plant broker-chosen fragments in Err/Warning — the defaults
	// now run unless the operator opts out); explicit `"redact": {}` keeps
	// the defaults; the operator may disable the built-ins or add their own
	// patterns via the knobs below. The signer's audit carries request
	// metadata rather than the raw command, but errors can embed user text —
	// every persistent sink applies the same invariant.
	// To run with NO rules at all (replicating the old absent=disabled
	// behaviour): {"redact": {"disable_defaults": true, "patterns": []}}.
	Redact *redact.Config `json:"redact,omitempty"`

	// StateDB: optional path to the SQLite state database that persists runtime
	// grants, approve-and-learn waivers, and the kill-switch freeze set (#117)
	// across restarts (pure-Go driver, no system dependency; WAL mode leaves
	// state.db-wal/-shm sidecar files next to it). Empty or absent = in-memory
	// only (previous behaviour: grants/waivers/freezes are lost on restart, kept
	// across reloads); without it a /v1/freeze is refused unless opted in as
	// volatile. If set and the database cannot be opened or migrated, the signer
	// refuses to start (fail-closed). Production: /var/lib/infrabroker/signer/state.db.
	StateDB string `json:"state_db,omitempty"`

	// MaxGrantTTLSeconds: optional upper bound on a runtime grant's TTL
	// (POST /v1/policy/hosts/{host}/grants). 0 or absent = no cap.
	MaxGrantTTLSeconds int `json:"max_grant_ttl_seconds,omitempty"`

	// ReloadCallers: client cert CNs authorised to invoke POST /v1/reload.
	// Empty = HTTP endpoint disabled (403); SIGHUP still works locally.
	ReloadCallers []string `json:"reload_callers"`

	// TrustedForwarders: client cert CNs authorised to act on behalf of another
	// broker (on_behalf_of field / X-On-Behalf-Of header). This is the control
	// plane CN. Only these CNs may impersonate a broker for RBAC; any other CN
	// sending on_behalf_of is rejected.
	TrustedForwarders []string `json:"trusted_forwarders,omitempty"`

	// Hosts: issuance policy + connectivity per host. Single source of truth:
	// the broker fetches addr/user/host_key/jump via GET /v1/hosts.
	Hosts signer.PolicyTable `json:"hosts"`

	// Callers: group-based RBAC. Maps broker mTLS cert CN → allowed groups.
	// A non-empty table is authoritative and default-deny (v2.0.0): a CN absent
	// from it sees and signs NO hosts. An unlisted CN inherits a reserved
	// "_default" entry if present, else the zero policy (no groups). Add
	// "_default" with groups to grant unlisted CNs a baseline. An empty/absent
	// table configures no RBAC and leaves every caller unrestricted. A present CN
	// can only see and sign hosts whose groups field intersects allowed_groups.
	Callers signer.CallerTable `json:"callers,omitempty"`

	// CommandPolicies is a named library of command policies, attachable to
	// groups. GroupCommandPolicies maps a group name to the policy names that
	// apply to its hosts; the reserved group "_default" applies to every host.
	// A host's effective firewall is the composition of its inline command_policy
	// and the policies of all its groups (additive union; deny wins).
	CommandPolicies      map[string]signer.CommandPolicy `json:"command_policies,omitempty"`
	GroupCommandPolicies map[string][]string             `json:"group_command_policies,omitempty"`

	// Kubernetes is the optional Kubernetes target: a parallel map of clusters,
	// each with its own default-deny ActionPolicy, ServiceAccount bindings, and
	// a minter credential (token_file) whose RBAC is only `create` on
	// serviceaccounts/token. Absent = SSH-only signer (backward compatible).
	Kubernetes *K8sConfig `json:"kubernetes,omitempty"`

	// EnvelopeKey is the path to the 32-byte Ed25519 seed that signs sealed-exec
	// envelopes (#144) — a dedicated key, not the SSH CA. Required when any host
	// sets sealed_exec (config load fails otherwise: that host's sessions would be
	// pinned to the shim with nothing able to sign the envelopes it demands). The
	// signer logs the matching public key at startup; pin it on each sealed host
	// with deploy/install-shim.sh. Exactly one seed: rotation is done on the HOST
	// side, where the pinned file accepts the outgoing and incoming key together
	// (runbook in docs/OPERATIONS.md § 2.2). Absent = sealed exec unavailable
	// (the default).
	EnvelopeKey string `json:"envelope_key,omitempty"`

	// EnvelopeMLDSAKey is the path to the 32-byte ML-DSA-44 seed that, together
	// with envelope_key, signs v2 (hybrid) sealed-exec envelopes (#867). Required
	// when any host sets envelope_version 2. The signer logs the pinned-pair line
	// ("mldsa44-ed25519 <base64>") to pin on those hosts; broker-ctl envelope
	// pubkey --seed … --mldsa-seed … derives it offline. Absent = v1 only.
	EnvelopeMLDSAKey string `json:"envelope_mldsa_key,omitempty"`

	// EndUserOIDC configures signer-side re-validation of the end user's OIDC
	// bearer token (#143). When set, callers opted in via
	// callers[cn].require_verified_end_user get their end_user/end_user_groups
	// derived from the verified JWT (forwarded by the HTTP frontend) instead of
	// trusted verbatim — closing THREAT_MODEL gap #2. Absent = the feature is off
	// and any caller that sets require_verified_end_user fails closed. The
	// audience MUST equal the HTTP frontend's oauth.audience (the aud the IdP
	// puts in the frontend's tokens), or aud validation rejects every token;
	// issuer/user_claim/groups_claim/context_claim SHOULD
	// mirror the frontend's oauth block so the signer derives the same identity,
	// groups and attribution context.
	EndUserOIDC *EndUserOIDCConfig `json:"end_user_oidc,omitempty"`
}

// EndUserOIDCConfig configures the signer's OIDC verifier used to re-validate
// the end user's bearer token (#143). It mirrors the HTTP frontend's oauth
// block (internal/broker.OAuthConfig); keep the two in lockstep on issuer,
// audience, and claim names.
type EndUserOIDCConfig struct {
	// Issuer is the OIDC provider URL (e.g. https://keycloak.example/realms/x);
	// discovery + JWKS are fetched from it. Mirror the frontend's oauth.issuer.
	Issuer string `json:"issuer"`
	// Audience is the expected value of the aud claim. It MUST equal the HTTP
	// frontend's oauth.audience, or aud validation rejects every token. That is
	// the aud the IdP issues for the frontend: often its resource_url, but on
	// Microsoft Entra ID (v2 tokens) the API app's client id.
	Audience string `json:"audience"`
	// RequiredScopes are the scopes the token must carry; the signer enforces
	// them on its own re-validation (VerifyEndUser), independently of the
	// frontend's middleware.
	RequiredScopes []string `json:"required_scopes,omitempty"`
	// UserClaim is the claim used as the end-user identity (default "sub").
	// Mirror the frontend's oauth.user_claim so both derive the same end_user.
	UserClaim string `json:"user_claim,omitempty"`
	// GroupsClaim is the claim that carries the groups/roles re-verified for
	// per-user RBAC. Empty = the signer cannot re-verify groups, so a request
	// asserting end_user_groups from a require_verified_end_user caller is
	// denied; when set, a token WITHOUT the claim is rejected (fail-closed).
	// Mirror the frontend's oauth.groups_claim.
	GroupsClaim string `json:"groups_claim,omitempty"`
	// ContextClaim is an optional claim whose string value is re-verified as
	// attribution context (certificate KeyID ctx= and the audit record's
	// end_user_context), e.g. "sandbox_id". Attribution only, never
	// authorisation; a token without it is accepted. Empty = an asserted
	// end_user_context is dropped with a warning. Mirror the frontend's
	// oauth.context_claim.
	ContextClaim string `json:"context_claim,omitempty"`
	// MaxTokenAgeSeconds limits the age of the token since issuance (iat claim).
	// 0 = no limit (accepts any token within its exp). Recommended: 3600 (1h).
	// Fail-closed when set: a token without a numeric iat is rejected.
	MaxTokenAgeSeconds int `json:"max_token_age_seconds,omitempty"`
	// ClockSkewSeconds is the tolerance applied to the nbf and iat claims to
	// absorb small clock differences between the IdP and this host. 0 selects a
	// 1-minute default; a negative value disables the tolerance.
	ClockSkewSeconds int `json:"clock_skew_seconds,omitempty"`
}

// K8sConfig groups the Kubernetes clusters under the "kubernetes" config key.
type K8sConfig struct {
	Clusters signer.ClusterTable `json:"clusters"`
}

func main() {
	cfgPath := flag.String("config", "signer.json", "path to the JSON/JSONC configuration file")
	showVersion := flag.Bool("version", false, "print version and exit")
	verbose := flag.Bool("verbose", false, "with --version, print detailed build info")
	flag.Parse()

	if *showVersion {
		version.Print(*verbose)
		return
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// The grant store is created once and shared into every rebuilt Local, so
	// runtime grants survive config reloads. With state_db they also survive
	// restarts (write-through + reload at startup); without it they are lost
	// on restart (fail-safe: grants only widen).
	grantStore := signer.NewGrantStore()
	freezeStore := signer.NewFreezeStore()
	if cfg.StateDB != "" {
		stateDB, err := statedb.Open(cfg.StateDB, signer.StateMigrations())
		if err != nil {
			log.Fatalf("state db: %v", err)
		}
		defer stateDB.Close()
		grantStore, err = signer.NewGrantStoreDB(stateDB)
		if err != nil {
			log.Fatalf("state db: %v", err)
		}
		// Fail-closed: unlike grants, a freeze that fails to load must abort
		// startup rather than silently un-freeze a blocked subject.
		freezeStore, err = signer.NewFreezeStoreDB(stateDB)
		if err != nil {
			log.Fatalf("state db: %v", err)
		}
		log.Printf("state db: %s (%d live grants, %d freezes restored)",
			cfg.StateDB, len(grantStore.List(time.Now())), len(freezeStore.List()))
	} else {
		log.Printf("warning: state_db is not set — runtime grants, approve-and-learn waivers and freezes are volatile (lost on restart); a freeze via /v1/freeze needs allow_volatile (see: broker-ctl doctor --security)")
	}

	startupCfg := *cfg // restart-only settings as the running process uses them (#886)
	local, err := buildState(context.Background(), cfg, grantStore)
	if err != nil {
		log.Fatalf("%v", err)
	}

	endUserVerifier, err := buildEndUserVerifier(context.Background(), cfg)
	if err != nil {
		log.Fatalf("%v", err)
	}

	seed, err := os.ReadFile(cfg.AuditKey)
	if err != nil {
		log.Fatalf("reading audit key: %v", err)
	}
	if len(seed) < ed25519.SeedSize {
		log.Fatalf("audit key too short")
	}
	auditLog, err := audit.Open(cfg.AuditLog, ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]))
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer auditLog.Close()
	if err := auditLog.ConfigureCheckpoints("signer", cfg.AuditPQKey, cfg.AuditCheckpointEntries, cfg.AuditCheckpointSeconds); err != nil {
		log.Fatalf("audit: %v", err)
	}

	// #400: redaction defaults to the built-in patterns even with no `redact`
	// block — a compromised broker can plant broker-chosen fragments in the
	// Err/Warning free-text fields, so the persistent sink must scrub them by
	// default. A zero-rule redactor (disable_defaults, no patterns) opts out.
	redactor, rerr := redact.New(cfg.Redact)
	if rerr != nil {
		log.Fatalf("redact: %v", rerr)
	}
	if redactor != nil {
		auditLog.SetRedactor(redactor)
	}

	auditFailClosed, err := audit.FailClosed(cfg.AuditFailMode)
	if err != nil {
		log.Fatalf("%v", err)
	}

	// require_pq_tls is read on every handshake (hot-reloadable, #886), so the
	// listener never needs to be rebuilt to turn it on or off.
	pqReq := &auth.PQRequirement{}
	if err := pqReq.Set(cfg.RequirePQTLS); err != nil {
		log.Fatalf("tls: %v", err)
	}
	tlsCfg, err := auth.ServerTLSConfig(cfg.ServerCert, cfg.ServerKey, cfg.ClientCA, auth.RequirePQKexLive(pqReq))
	if err != nil {
		log.Fatalf("tls: %v", err)
	}

	srv := &server{
		local:           local,
		audit:           auditLog,
		hosts:           cfg.Hosts,
		callers:         cfg.Callers,
		reloadCN:        reloadSet(cfg.ReloadCallers),
		forwarders:      reloadSet(cfg.TrustedForwarders),
		signRateMin:     cfg.SignRateLimitPerMin,
		cfgPath:         *cfgPath,
		grants:          grantStore,
		freezes:         freezeStore,
		maxGrantTTL:     time.Duration(cfg.MaxGrantTTLSeconds) * time.Second,
		rateLimiter:     signer.NewRateLimiter(),
		auditFailClosed: auditFailClosed,
		endUserVerifier: endUserVerifier,
		endUserOIDCCfg:  cfg.EndUserOIDC,
		pqTLS:           pqReq,
		startup:         &startupCfg,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sign", srv.handleSign)
	mux.HandleFunc("/v1/hosts", srv.handleHosts)
	mux.HandleFunc("/v1/reload", srv.handleReload)
	// Validated policy mutation: add/remove a command_policy allow rule for a host
	// (auth: reload_callers). Validates + persists atomically + applies in-memory.
	mux.HandleFunc("POST /v1/policy/hosts/{host}/allow", srv.handlePolicyAllow)
	mux.HandleFunc("DELETE /v1/policy/hosts/{host}/allow", srv.handlePolicyAllow)
	// Runtime widen-only grants: time-boxed allow rules on an allowlist host that
	// expire on their own (auth: reload_callers). Persisted when state_db is set;
	// memory-only (lost on restart) otherwise.
	mux.HandleFunc("POST /v1/policy/hosts/{host}/grants", srv.handleGrantCreate)
	mux.HandleFunc("GET /v1/policy/grants", srv.handleGrantList)
	mux.HandleFunc("DELETE /v1/policy/grants/{id}", srv.handleGrantRevoke)
	// Full host-policy read for operators (auth: reload_callers): the current
	// in-memory table, same schema as signer.json "hosts". Unlike GET /v1/hosts
	// (caller-scoped connectivity view) it exposes every internal policy field,
	// so it shares the mutation trust tier. Used by `broker-ctl host list --remote`.
	mux.HandleFunc("GET /v1/policy/hosts", srv.handlePolicyHostsRead)
	// Kubernetes cluster connectivity for the broker (group-filtered like
	// /v1/hosts). No-op when no clusters are configured.
	mux.HandleFunc("GET /v1/clusters", srv.handleClusters)

	// Kill switch (#117): freeze/unfreeze a subject (auth: reload_callers) and
	// stream the current freeze set to brokers (auth: any mTLS caller, like
	// /v1/hosts) so they can kill matching live sessions.
	mux.HandleFunc("POST /v1/freeze", srv.handleFreeze)
	mux.HandleFunc("POST /v1/unfreeze", srv.handleUnfreeze)
	mux.HandleFunc("GET /v1/revocations", srv.handleRevocations)

	// Hot-reload via SIGHUP (in addition to the HTTP endpoint). Local to the
	// host, so it bypasses the reload_callers allowlist.
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGHUP)
		for range ch {
			n, err := srv.reload()
			if err != nil {
				log.Printf("reload (SIGHUP): error: %v (keeping previous config)", err)
				srv.auditReload("SIGHUP", 0, "reload-failed", err)
				continue
			}
			log.Printf("reload (SIGHUP): %d hosts in policy", n)
			srv.auditReload("SIGHUP", n, "reloaded", nil)
		}
	}()

	// Optional auto-reload: poll the config file and hot-reload on change (same
	// validated/atomic path as SIGHUP). Off by default; local to the host, so it
	// bypasses the reload_callers allowlist exactly like SIGHUP does.
	if cfg.AutoReloadSeconds > 0 {
		go watchConfig(*cfgPath, time.Duration(cfg.AutoReloadSeconds)*time.Second, srv)
	}

	// Optional monitoring listener (/healthz, /metrics). Plain HTTP on its own
	// address; lives for the whole process (dies with it), so no ctx wiring.
	go monitor.Serve(context.Background(), cfg.MonitorListen, "signer")

	// Periodically drop expired runtime grants/waivers so they do not linger in
	// memory until the next list call (they are also filtered out at decision time).
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for range t.C {
			srv.grants.Purge(time.Now())
		}
	}()

	// A1: timeouts to prevent connection exhaustion (slowloris and hung connections).
	httpSrv := &http.Server{
		Addr:         cfg.Listen,
		Handler:      auth.NewKexReporter("signer").Middleware(auth.CallerCNIdentity, mux),
		TLSConfig:    tlsCfg,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	log.Printf("signer (mTLS) on %s; %d hosts in policy", cfg.Listen, len(cfg.Hosts))
	// Graceful shutdown drains in-flight requests and lets the deferred
	// auditLog.Close() flush the chain on SIGINT/SIGTERM.
	httpserve.RunTLS(httpSrv, "signer", 10*time.Second)
}

// watchConfig polls path every interval and triggers a validated hot-reload when
// the file's mtime changes. Dependency-free (no fsnotify); the reload itself
// validates and atomically swaps, keeping the previous good state on any error,
// so a half-written file mid-save is rejected and re-applied on the next tick.
func watchConfig(path string, interval time.Duration, srv *server) {
	last := configModTime(path)
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		mt := configModTime(path)
		if mt.IsZero() || mt.Equal(last) {
			continue
		}
		last = mt
		n, err := srv.reload()
		if err != nil {
			log.Printf("reload (auto): error: %v (keeping previous config)", err)
			srv.auditReload("auto-reload", 0, "reload-failed", err)
			continue
		}
		log.Printf("reload (auto): %d hosts in policy", n)
		srv.auditReload("auto-reload", n, "reloaded", nil)
	}
}

func configModTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// buildState constructs the hot-reloadable state (signer + host policy) from
// the config: loads CA key(s) and materialises the default TTL.
// Returns an error without touching anything on failure, so an invalid reload
// does not leave the signer in a broken state.
// buildState compiles the policy and builds the *signer.Local. grants is the
// shared, stable GrantStore (created once in main and threaded through every
// rebuild) so runtime grants survive config reloads; pass nil for none.
func buildState(ctx context.Context, cfg *Config, grants signer.GrantProvider) (*signer.Local, error) {
	// The CA hard-rejects any certificate TTL over 15m (ca.BuildAndSign), so a
	// global max_ttl_seconds above that cap would make every issuance for a host
	// with no per-host max_ttl_seconds fail at request time. Reject it at load,
	// mirroring the per-host check in CompileHostPolicies (#45), instead of
	// surfacing a silent per-request denial.
	if cfg.MaxTTLSeconds > 900 {
		return nil, fmt.Errorf("max_ttl_seconds %d exceeds the 900s (15m) certificate cap", cfg.MaxTTLSeconds)
	}
	// Production-hardening nudges (broker-ctl doctor --security checks the full
	// deploy/README checklist). An empty callers table is the one genuine
	// fail-open RBAC config (allow-all), so it is warned below; a non-empty table
	// is default-deny for unlisted CNs since v2.0.0, so no _default nudge is needed.
	if cfg.SignRateLimitPerMin <= 0 {
		log.Printf("warning: sign_rate_limit_per_min is not set — no per-caller signing cap (see: broker-ctl doctor --security)")
	}
	if len(cfg.Callers) == 0 {
		log.Printf("warning: callers table is empty — RBAC is allow-all: every authenticated mTLS client CN is unrestricted (see: broker-ctl doctor --security)")
	}
	// Compile + validate the host policies before touching anything so an invalid
	// reload (bad command_policy regex, unknown mode, dangling jump, unknown group
	// policy reference) is rejected up front and the previous good state is
	// preserved. The compiled table carries each host's effective PolicySet.
	compiled, err := signer.CompileHostPolicies(cfg.Hosts, cfg.CommandPolicies, cfg.GroupCommandPolicies)
	if err != nil {
		return nil, fmt.Errorf("invalid host policy: %w", err)
	}
	defaultCA, groupCAs, err := ca.LoadGroupCAs(ctx, cfg.CAKey, cfg.CAKeys)
	if err != nil {
		return nil, fmt.Errorf("loading CA keys: %w", err)
	}
	defaultTTL := time.Duration(cfg.MaxTTLSeconds) * time.Second
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	local := signer.NewLocalWithGrants(defaultCA, groupCAs, compiled, defaultTTL, grants)

	// Sealed exec (#144): attach the envelope key, failing closed when a host
	// declares sealed_exec without one.
	if err := attachEnvelopeKey(local, cfg); err != nil {
		return nil, err
	}

	// Optional Kubernetes target: compile the clusters (validates + reads each
	// ca_cert, disjoint from host names) and build the bound-token minter.
	if cfg.Kubernetes != nil && len(cfg.Kubernetes.Clusters) > 0 {
		clusters, err := signer.CompileClusterPolicies(cfg.Kubernetes.Clusters, cfg.Hosts)
		if err != nil {
			return nil, fmt.Errorf("invalid kubernetes policy: %w", err)
		}
		minter := k8s.NewMinter(minterTargets(clusters))
		local.WithK8s(clusters, minter)
	}
	return local, nil
}

// minterTargets projects the compiled clusters into the minter's per-cluster
// token-request targets (API server, CA PEM, and the minter credential path).
func minterTargets(clusters signer.ClusterTable) map[string]k8s.MinterTarget {
	targets := make(map[string]k8s.MinterTarget, len(clusters))
	for name, cp := range clusters {
		targets[name] = k8s.MinterTarget{
			Target:    k8s.Target{APIServer: cp.APIServer, CAPEM: cp.CAPEM, RequirePQKex: cp.RequirePQKex},
			TokenFile: cp.TokenFile,
		}
	}
	return targets
}

type localSigner interface {
	signer.Signer
	HostAllowlistActive(host string) (exists, allowlist bool)
	Clusters() signer.ClusterTable
}

// reloadSet converts the list of admin CNs into a set for O(1) lookup.
func reloadSet(cns []string) map[string]struct{} {
	m := make(map[string]struct{}, len(cns))
	for _, cn := range cns {
		if cn != "" {
			m[cn] = struct{}{}
		}
	}
	return m
}

type server struct {
	// mu protects hot-reloadable state.
	mu          sync.RWMutex
	local       localSigner
	hosts       signer.PolicyTable
	callers     signer.CallerTable
	reloadCN    map[string]struct{}
	forwarders  map[string]struct{}
	signRateMin int // per-CN /v1/sign requests per minute; 0 = disabled

	// endUserVerifier re-validates the end user's OIDC bearer for callers with
	// require_verified_end_user (#143). nil when end_user_oidc is not configured.
	// Read through mu (hot-reloadable) like the fields above. endUserOIDCCfg is the
	// config it was built from, so reload can rebuild it only when it actually
	// changed (avoiding needless OIDC discovery and coupling every reload to IdP
	// reachability).
	endUserVerifier *oauth.Verifier
	endUserOIDCCfg  *EndUserOIDCConfig

	// pqTLS is require_pq_tls as the listener reads it per handshake; reload and
	// policy mutations set it from the file. startup is the config the process
	// started with, for the restart-only settings a reload cannot apply (#886).
	pqTLS   *auth.PQRequirement
	startup *Config

	// writeMu serialises config mutations (POST/DELETE /v1/policy) AND reload()
	// so a SIGHUP/auto-reload that started on an older file cannot swap memory
	// back over a concurrent narrowing (#378).
	writeMu sync.Mutex

	// Immutable after startup.
	audit   *audit.Log
	cfgPath string

	// auditFailClosed denies the audited action when the audit log cannot be
	// written (audit_fail_mode=closed, the default). False = fail-open (log and
	// proceed).
	auditFailClosed bool

	// grants is the shared runtime grant store (widen-only command-policy grants).
	// Created once and reused across reloads so live grants are not lost on a
	// config reload; its own mutex makes it concurrency-safe. maxGrantTTL caps a
	// grant's TTL at creation (0 = no cap).
	grants      *signer.GrantStore
	maxGrantTTL time.Duration

	// freezes is the shared kill-switch freeze store (#117): frozen subjects are
	// denied on /v1/sign and /v1/hosts and streamed to brokers via
	// /v1/revocations. Created once and reused across reloads; own mutex.
	freezes *signer.FreezeStore

	// rateLimiter holds the per-CN /v1/sign token buckets. Created once and
	// kept across reloads (its own mutex makes it concurrency-safe); the limit
	// itself lives in signRateMin so a reload applies instantly.
	rateLimiter *signer.RateLimiter
}

// signRate returns the hot-reloadable per-CN /v1/sign rate limit.
func (s *server) signRate() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signRateMin
}

// admitDenial gates an admin-endpoint authorisation denial (policy-read-denied,
// policy-denied, grant-denied, reload-denied) on the caller's per-CN budget
// before the denial is audited (#464). Each of those denials appends a signed
// and fsynced record under the audit mutex, so without a cap any mTLS client
// could loop an admin endpoint to grow and rotate the log and serialise every
// legitimate sign behind its fsyncs — the amplifier /v1/sign already refuses
// to be. The same bucket and limit as /v1/sign apply (sign_rate_limit_per_min,
// keyed on the authenticated CN; 0 = disabled, matching the sign path): the
// first `limit` denials per minute are audited and answered 403 as before,
// the excess gets 429 with Retry-After and, like a rate-limited sign request,
// is deliberately not audited. Authorised callers never reach this gate.
// Returns false after writing the 429 when the caller is over budget.
func (s *server) admitDenial(w http.ResponseWriter, caller string) bool {
	limit := s.signRate()
	if limit <= 0 || s.rateLimiter == nil || s.rateLimiter.Allow(caller, limit) {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(signer.RetryAfter(limit)))
	http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	return false
}

// frozenDenialKeyPrefix namespaces the frozen-denial audit buckets inside the
// shared RateLimiter. It starts with a NUL, which auth.CallerCN rejects in any
// CN (control characters), so the key can never equal a CN's /v1/sign bucket.
const frozenDenialKeyPrefix = "\x00frozen-denied\x00"

// admitFrozenDenialAudit reports whether a frozen-subject denial on the
// discovery endpoints (GET /v1/hosts, /v1/clusters) should be audited (#828).
// Each record is signed and fsynced under the audit mutex, and the frozen
// identity is presumed compromised, so the audit is capped at
// sign_rate_limit_per_min records per minute per frozen subject (0 = disabled:
// audit every denial). The bucket is deliberately NOT the /v1/sign per-CN one:
// behind a trusted forwarder the peer CN is the control plane, and charging a
// frozen downstream broker's polling to it would let the kill switch's target
// drain the forwarder's signing budget. Keying on the frozen subject is safe
// against rotation because only operators add frozen subjects, so the number
// of buckets is bounded by the freeze set. The caller is answered 403 either
// way; the budget only suppresses the audit record.
func (s *server) admitFrozenDenialAudit(subj signer.FreezeSubject) bool {
	limit := s.signRate()
	if limit <= 0 || s.rateLimiter == nil {
		return true
	}
	return s.rateLimiter.Allow(frozenDenialKeyPrefix+subj.Kind+"="+subj.Value, limit)
}

// snapshot returns the current state under RLock, so handlers do not read
// fields while a reload is replacing them.
func (s *server) snapshot() (localSigner, signer.PolicyTable, signer.CallerTable, map[string]struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.local, s.hosts, s.callers, s.forwarders
}

// endUserOIDC returns the signer-side end-user OIDC verifier under RLock (nil
// when end_user_oidc is not configured).
func (s *server) endUserOIDC() *oauth.Verifier {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endUserVerifier
}

// rederiveEndUser re-validates the forwarded end-user OIDC bearer and overwrites
// req.EndUser/req.EndUserGroups with the identity derived from the verified JWT,
// for callers opted into require_verified_end_user (#143). A compromised broker
// then cannot stamp an arbitrary end user into the cert KeyID or the signed
// audit trail (THREAT_MODEL gap #2). It is a no-op (nil) for callers not opted
// in. Returns a non-nil error when a gated caller cannot be verified — no issuer
// configured, no token forwarded, or an invalid token — and the handler must
// DENY (fail-closed).
func (s *server) rederiveEndUser(ctx context.Context, callers signer.CallerTable, caller string, req *signer.WireRequest) error {
	if !callers.MayRequireVerifiedEndUser(caller) {
		return nil
	}
	v := s.endUserOIDC()
	if v == nil {
		return fmt.Errorf("end-user verification required for caller %q but no end_user_oidc issuer is configured", caller)
	}
	if req.BearerToken == "" {
		return fmt.Errorf("end-user verification required but no bearer token was forwarded")
	}
	ident, err := v.VerifyEndUser(ctx, req.BearerToken)
	if err != nil {
		return fmt.Errorf("end-user token verification failed: %w", err)
	}
	endUser, groups := ident.UserID, ident.Groups
	// Re-apply the token-char gate to the derived values: sub/groups/context
	// come from the IdP and feed the space-separated audit stream, so they must
	// be as safe as the broker-asserted values gated earlier in handleSign.
	if signer.HasUnsafeTokenChar(endUser) {
		return fmt.Errorf("end_user derived from token contains control or whitespace characters")
	}
	for _, g := range groups {
		if signer.HasUnsafeTokenChar(g) {
			return fmt.Errorf("group derived from token contains control or whitespace characters")
		}
	}
	if signer.HasUnsafeTokenChar(ident.Context) {
		return fmt.Errorf("end_user_context derived from token contains control or whitespace characters")
	}
	// Fail closed on an asymmetric config: VerifyEndUser returns nil groups ONLY
	// when no groups_claim is configured. If the broker nonetheless asserted a
	// per-user group restriction (non-nil EndUserGroups), overwriting it with nil
	// would DISCARD that restriction and widen the end user to the caller CN's
	// whole allowlist — the deny-all→unrestricted inversion the EndUserGroups
	// contract warns about (internal/signer/remote.go). Refuse instead. An
	// attribution-only frontend (no groups_claim, asserts nil groups) is
	// unaffected: nil in, nil derived, no restriction discarded.
	if groups == nil && req.EndUserGroups != nil {
		return fmt.Errorf("caller asserted end_user_groups but end_user_oidc has no groups_claim to re-verify them (configure groups_claim to mirror the frontend, or stop asserting groups)")
	}
	// Overwrite the broker-asserted identity with the verified one. groups keeps
	// the nil-vs-empty contract: nil = no groups claim configured (per-user RBAC
	// not derived here); non-nil empty = an authenticated user with zero groups
	// (deny every host).
	req.EndUser = endUser
	req.EndUserGroups = groups
	// The attribution context follows the identity: for a gated caller it is
	// whatever the verified JWT carries (empty when the claim is absent or no
	// context_claim is configured), never the broker's assertion — otherwise a
	// compromised broker could stamp an arbitrary sandbox_id into the audit of
	// a request whose end user was verified.
	if req.EndUserContext != "" && v.ContextClaim() == "" {
		// Asymmetric config: the frontend derives a context but this signer has
		// no context_claim to re-verify it, so it is dropped (never kept as
		// asserted). Say so, or the operator sees empty attribution with no
		// hint; mirroring the frontend's oauth.context_claim fixes it.
		log.Printf("warning: caller %q asserted end_user_context but end_user_oidc has no context_claim to re-verify it — dropped; mirror the frontend's oauth.context_claim in end_user_oidc", caller)
	}
	req.EndUserContext = ident.Context
	return nil
}

// attachEnvelopeKey loads the sealed-exec envelope key (a 32-byte Ed25519 seed
// on disk, like the audit chain key) and attaches it to the signer (#144). It
// fails closed when a host declares sealed_exec but no envelope_key is
// configured: that host's session certs are pinned to the shim, so with nothing
// able to sign envelopes every command would be refused at the host. Logs the
// public key so an operator can pin it on the sealed hosts.
func attachEnvelopeKey(local *signer.Local, cfg *Config) error {
	sealedHosts := sealedHostNames(cfg.Hosts)
	// The host name rides in the certificate's force-command ("infrabroker-shim
	// <host>"), which sshd runs through the user's shell, so it must be a single
	// safe token. Reject at load rather than at request time.
	for _, h := range sealedHosts {
		if !sealed.ValidHostName(h) {
			return fmt.Errorf("host %q sets sealed_exec but its name is not a shell-safe token: sealed_exec host names must match [A-Za-z0-9][A-Za-z0-9._-]* (the name is carried in the certificate force-command) (#144)", h)
		}
	}
	if cfg.EnvelopeKey == "" {
		if len(sealedHosts) > 0 {
			return fmt.Errorf("hosts %v set sealed_exec but envelope_key is not configured (#144)", sealedHosts)
		}
		if cfg.EnvelopeMLDSAKey != "" {
			return fmt.Errorf("envelope_mldsa_key is set without envelope_key: a v2 envelope is signed by both (#867)")
		}
		return nil
	}
	seed, err := os.ReadFile(cfg.EnvelopeKey)
	if err != nil {
		return fmt.Errorf("reading envelope key: %w", err)
	}
	key, err := sealed.KeyFromSeed(seed)
	if err != nil {
		return err
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("envelope key: unexpected public key type %T", key.Public())
	}
	local.WithEnvelopeKey(key)
	v2Hosts := envelopeV2HostNames(cfg.Hosts)
	pairLine, err := attachEnvelopeMLDSAKey(local, cfg, pub, v2Hosts)
	if err != nil {
		return err
	}
	if len(sealedHosts) == 0 {
		log.Printf("warning: envelope_key is configured but no host sets sealed_exec — sealed exec is inert (#144)")
		return nil
	}
	log.Printf("sealed exec: %d host(s) %v; envelope public key (pin this on those hosts): %s",
		len(sealedHosts), sealedHosts, sealed.PublicKeyString(pub))
	if pairLine != "" {
		log.Printf("sealed exec v2: %d host(s) %v use envelope_version 2; envelope key pair (pin this line on hosts that take v2): %s",
			len(v2Hosts), v2Hosts, pairLine)
	}
	return nil
}

// attachEnvelopeMLDSAKey loads the ML-DSA-44 half of the v2 envelope key
// (#867) and returns the pinned-pair line for it, or "" when none is
// configured. A host with envelope_version 2 and no ML-DSA key fails the load:
// the signer must never quietly mint v1 for a host whose shim may require v2.
func attachEnvelopeMLDSAKey(local *signer.Local, cfg *Config, edPub ed25519.PublicKey, v2Hosts []string) (string, error) {
	if cfg.EnvelopeMLDSAKey == "" {
		if len(v2Hosts) > 0 {
			return "", fmt.Errorf("hosts %v set envelope_version 2 but envelope_mldsa_key is not configured (#867)", v2Hosts)
		}
		return "", nil
	}
	seed, err := os.ReadFile(cfg.EnvelopeMLDSAKey)
	if err != nil {
		return "", fmt.Errorf("reading envelope ML-DSA key: %w", err)
	}
	ml, err := pqsig.KeyFromSeed(seed)
	if err != nil {
		return "", fmt.Errorf("envelope_mldsa_key: %w", err)
	}
	local.WithEnvelopeMLDSAKey(ml)
	return sealed.PairString(edPub, ml.PublicKey()), nil
}

// envelopeV2HostNames lists the sealed hosts set to envelope_version 2, sorted.
func envelopeV2HostNames(hosts signer.PolicyTable) []string {
	var out []string
	for name, hp := range hosts {
		if hp.SealedExec && hp.EnvelopeVersion == sealed.Version2 {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// sealedHostNames lists the hosts with sealed_exec, sorted for a stable message.
func sealedHostNames(hosts signer.PolicyTable) []string {
	var out []string
	for name, hp := range hosts {
		if hp.SealedExec {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// buildEndUserVerifier constructs the signer-side OIDC verifier used to
// re-validate the end user's bearer for callers with require_verified_end_user
// (#143). Returns (nil, nil) when end_user_oidc is absent, and warns when a
// caller opts into re-validation with no issuer configured (that caller then
// fails closed on every request). Called at startup and on reload; a discovery
// or config error fails the (re)load, leaving prior state untouched.
func buildEndUserVerifier(ctx context.Context, cfg *Config) (*oauth.Verifier, error) {
	if cfg.EndUserOIDC == nil {
		for cn, cp := range cfg.Callers {
			// The flag is inert on _default (see MayRequireVerifiedEndUser), so
			// warning about it there would be false.
			if cn != signer.DefaultCallerKey && cp.RequireVerifiedEndUser {
				log.Printf("warning: caller %q sets require_verified_end_user but no end_user_oidc issuer is configured — every signing request from that caller will be DENIED (fail-closed) until the end_user_oidc block is added (#143)", cn)
			}
		}
		return nil, nil
	}
	c := cfg.EndUserOIDC
	v, err := oauth.NewVerifier(ctx, oauth.Config{
		Issuer:         c.Issuer,
		Audience:       c.Audience,
		RequiredScopes: c.RequiredScopes,
		UserClaim:      c.UserClaim,
		GroupsClaim:    c.GroupsClaim,
		ContextClaim:   c.ContextClaim,
		MaxTokenAge:    time.Duration(c.MaxTokenAgeSeconds) * time.Second,
		ClockSkew:      time.Duration(c.ClockSkewSeconds) * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("end_user_oidc: %w", err)
	}
	// If a gated caller exists but no groups_claim is configured, the signer
	// cannot re-verify any end_user_groups the frontend asserts; rederiveEndUser
	// then DENIES such requests fail-closed (rather than silently widen access).
	// Warn so an operator who uses group RBAC on the frontend configures a
	// matching groups_claim instead of hitting denials at request time.
	if c.GroupsClaim == "" {
		for cn, cp := range cfg.Callers {
			if cn != signer.DefaultCallerKey && cp.RequireVerifiedEndUser {
				log.Printf("warning: end_user_oidc has no groups_claim but caller %q sets require_verified_end_user — requests from it that assert end_user_groups will be DENIED (the signer cannot re-verify groups); set groups_claim to mirror the frontend's oauth block (#143)", cn)
				break
			}
		}
	}
	return v, nil
}

// resolveCaller determines the effective caller identity for RBAC. When
// onBehalfOf is non-empty, it is honoured only if mtlsCN is a trusted
// forwarder; otherwise ok=false (the request must be rejected with 403).
func resolveCaller(mtlsCN, onBehalfOf string, forwarders map[string]struct{}) (caller string, ok bool) {
	if onBehalfOf == "" {
		return mtlsCN, true
	}
	if _, trusted := forwarders[mtlsCN]; trusted {
		return onBehalfOf, true
	}
	return "", false
}

// frozenSubject reports the freeze that blocks a request, testing the resolved
// caller and end user AND the raw mTLS peer CN (#203). The freeze check must run
// on the peer CN because a trusted forwarder's traffic is always on_behalf_of:
// checking only the resolved caller would make freezing the forwarder's own
// identity — the break-glass reason the kill switch exists — a no-op. peerCN and
// resolved coincide for a non-forwarder, so the second lookup is skipped then.
func (s *server) frozenSubject(peerCN, resolved, endUser string) (signer.FreezeSubject, bool) {
	if subj, frozen := s.freezes.Frozen(resolved, endUser); frozen {
		return subj, true
	}
	if peerCN != resolved {
		if subj, frozen := s.freezes.Frozen(peerCN, ""); frozen {
			return subj, true
		}
	}
	return signer.FreezeSubject{}, false
}

// afterReloadLock is invoked by reload after writeMu is held. Tests replace
// it to prove a concurrent mutateAllow cannot proceed until reload finishes.
var afterReloadLock = func() {}

// reload re-reads the config file and, if valid, atomically replaces the
// signer, the host policy, and the reload allowlist. On failure it leaves the
// state unchanged and returns an error. Returns the number of loaded hosts.
//
// writeMu is held for the whole read+build+swap so a concurrent mutateAllow
// cannot persist a narrowing that this reload then overwrites with the
// pre-mutation file it already read (#378).
func (s *server) reload() (int, error) {
	n, _, err := s.reloadWarn()
	return n, err
}

// reloadWarn is reload plus the warnings for settings of the new file that the
// running process cannot apply: they are logged here (so SIGHUP and the
// auto-reload say it too) and returned for POST /v1/reload to report (#886).
func (s *server) reloadWarn() (int, []string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	afterReloadLock()
	cfg, err := loadConfig(s.cfgPath)
	if err != nil {
		return 0, nil, fmt.Errorf("config: %w", err)
	}
	local, err := buildState(context.Background(), cfg, s.grants)
	if err != nil {
		return 0, nil, err
	}
	endUserVerifier, err := s.endUserVerifierFor(cfg)
	if err != nil {
		return 0, nil, err
	}
	if err := s.checkPQTLS(cfg); err != nil {
		return 0, nil, err
	}
	s.swapState(cfg, local, endUserVerifier)
	warnings := restartOnlyChanges(s.startup, cfg)
	for _, w := range warnings {
		log.Printf("reload: warning: %s", w)
	}
	return len(cfg.Hosts), warnings, nil
}

// checkPQTLS refuses, before anything is swapped, a require_pq_tls the process
// cannot honour (GODEBUG=tlsmlkem=0), so the previous config stays in force
// exactly as for any other bad reload.
func (s *server) checkPQTLS(cfg *Config) error {
	if s.pqTLS == nil {
		return nil
	}
	return s.pqTLS.Check(cfg.RequirePQTLS)
}

// restartOnlyChanges names the settings whose value in cfg differs from the one
// the running process started with. They are read once at startup, so a reload
// keeps the old value; saying nothing made an edit look applied (#886). The
// values are not printed: some are paths or redaction patterns.
func restartOnlyChanges(running, cfg *Config) []string {
	if running == nil {
		return nil
	}
	settings := []struct {
		name         string
		before, then any
	}{
		{"listen", running.Listen, cfg.Listen},
		{"server_cert", running.ServerCert, cfg.ServerCert},
		{"server_key", running.ServerKey, cfg.ServerKey},
		{"client_ca", running.ClientCA, cfg.ClientCA},
		{"audit_log", running.AuditLog, cfg.AuditLog},
		{"audit_key", running.AuditKey, cfg.AuditKey},
		{"audit_pq_key", running.AuditPQKey, cfg.AuditPQKey},
		{"audit_checkpoint_entries", running.AuditCheckpointEntries, cfg.AuditCheckpointEntries},
		{"audit_checkpoint_seconds", running.AuditCheckpointSeconds, cfg.AuditCheckpointSeconds},
		{"audit_fail_mode", running.AuditFailMode, cfg.AuditFailMode},
		{"redact", running.Redact, cfg.Redact},
		{"state_db", running.StateDB, cfg.StateDB},
		{"monitor_listen", running.MonitorListen, cfg.MonitorListen},
		{"max_grant_ttl_seconds", running.MaxGrantTTLSeconds, cfg.MaxGrantTTLSeconds},
		{"auto_reload_seconds", running.AutoReloadSeconds, cfg.AutoReloadSeconds},
	}
	var out []string
	for _, st := range settings {
		if !reflect.DeepEqual(st.before, st.then) {
			out = append(out, fmt.Sprintf("%s changed in the config but is read only at startup; the running signer keeps its previous value until it is restarted", st.name))
		}
	}
	return out
}

// endUserVerifierFor returns the end-user verifier to install alongside cfg:
// the current one when end_user_oidc is unchanged — so an unrelated policy
// reload or mutation neither fails on a transient IdP outage nor re-runs OIDC
// discovery needlessly (#143) — or a freshly built one when it changed.
func (s *server) endUserVerifierFor(cfg *Config) (*oauth.Verifier, error) {
	s.mu.RLock()
	sameOIDC := reflect.DeepEqual(cfg.EndUserOIDC, s.endUserOIDCCfg)
	verifier := s.endUserVerifier
	s.mu.RUnlock()
	if sameOIDC {
		return verifier, nil
	}
	return buildEndUserVerifier(context.Background(), cfg)
}

// swapState installs a freshly built state under mu in one step. It is THE
// place the hot-reloadable fields are swapped (#466): reload() and mutateAllow
// both go through it, so a policy mutation — which re-reads signer.json and
// rebuilds the full state from it — applies everything the file says (hosts,
// callers, admin tiers, the sign rate limit, the end-user verifier) rather
// than a hybrid of the new tables with the old rate limit / verifier when the
// file had been edited but not yet reloaded. Callers hold writeMu.
func (s *server) swapState(cfg *Config, local *signer.Local, verifier *oauth.Verifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.local = local
	s.hosts = cfg.Hosts
	s.callers = cfg.Callers
	s.reloadCN = reloadSet(cfg.ReloadCallers)
	s.forwarders = reloadSet(cfg.TrustedForwarders)
	s.signRateMin = cfg.SignRateLimitPerMin
	s.endUserVerifier = verifier
	s.endUserOIDCCfg = cfg.EndUserOIDC
	if s.pqTLS != nil {
		// Cannot fail: the callers checked it (checkPQTLS) before swapping.
		_ = s.pqTLS.Set(cfg.RequirePQTLS)
	}
}

func (s *server) handleSign(w http.ResponseWriter, r *http.Request) {
	// codingstyle:long-function: the /v1/sign endpoint reads as one
	// request→authorize→sign→respond flow; the security-critical ordering is
	// clearer inline than split across helpers.
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}

	// Per-CN rate limit (threat-model gap #4), keyed on the authenticated mTLS
	// peer — not on_behalf_of, which arrives in the body from a single forwarder
	// peer anyway — and checked before body parsing so a flooding client costs
	// as little as possible. Deliberately NOT audited per rejection: the
	// tamper-evident log must not become the flooding amplifier.
	if limit := s.signRate(); limit > 0 && !s.rateLimiter.Allow(caller, limit) {
		signRequestsTotal.With("rate-limited").Inc()
		w.Header().Set("Retry-After", strconv.Itoa(signer.RetryAfter(limit)))
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	// A2: limit the request body to prevent OOM from oversized payloads; the
	// limit is derived from the broker's command cap (signer.MaxSignBodyBytes).
	req, bodyOK := signer.ReadSignRequest(w, r)
	if !bodyOK {
		return
	}

	// Reject identity/intent fields that would splice forged tokens into the
	// signer audit record (auditEmission builds Entry.Command as a space-separated
	// key=value stream from these fields). This gate runs BEFORE any auditEmission,
	// so a malicious value cannot reach the tamper-evident log on the denial,
	// error, or issued paths — including session_mode, which authorizeIntent does
	// not whitespace-check on the one-shot issued path. Uses the same predicate as
	// authorizeIntent's KeyID gate so the two cannot drift.
	// The k8s_* fields are added here too: auditK8s builds the k8s audit record
	// as a space-separated key=value stream from these structured fields (never
	// from the free-form req.Command, which the client can craft with forged
	// tokens). Validating them here, before any auditK8s on the k8s denial
	// paths, keeps the stream unambiguous and unforgeable.
	for _, f := range []struct{ name, val string }{
		{"end_user", req.EndUser}, {"role", req.Role}, {"purpose", req.Purpose},
		{"session_mode", req.SessionMode}, {"sudo_user", req.SudoUser},
		{"k8s_verb", req.K8sVerb}, {"k8s_resource", req.K8sResource}, {"k8s_group", req.K8sGroup},
		{"k8s_namespace", req.K8sNamespace}, {"k8s_name", req.K8sName},
		{"end_user_context", req.EndUserContext},
		// req.Host also lands in Entry.Host on the pre-policy denial paths
		// below (no policy for host, unknown cluster, frozen- or end-user-
		// denied), where it is NOT replaced by the config-trusted hp.Addr.
		// Gate it here so it cannot carry token-stream separators or control
		// characters into the tamper-evident log.
		{"host", req.Host},
	} {
		if signer.HasUnsafeTokenChar(f.val) {
			http.Error(w, "invalid "+f.name+": control or whitespace characters not allowed", http.StatusBadRequest)
			return
		}
		// These identifiers also land in metadata fields of the signed audit
		// record (Host on the pre-policy denial paths, user=/ctx= tokens), which
		// fitEntry only trims as a last resort; no real identifier is anywhere
		// near this long, so cap them well below the body limit (#572).
		if len(f.val) > maxIdentifierLen {
			http.Error(w, "invalid "+f.name+": longer than "+strconv.Itoa(maxIdentifierLen)+" bytes", http.StatusBadRequest)
			return
		}
	}

	local, hosts, callers, forwarders := s.snapshot()

	// approved is honoured from a trusted forwarder (control plane), or from a
	// caller the operator opted into self-approval (#118, in-conversation
	// approvals: the same human requests and approves in the MCP client). Every
	// other broker cannot self-approve. Checked on the mTLS CN, before
	// resolveCaller, so on_behalf_of cannot borrow another CN's opt-in.
	_, isForwarder := forwarders[caller]
	selfApproves := callers.MaySelfApprove(caller)
	effectiveApproved := req.Approved && (isForwarder || selfApproves)

	// Resolve the effective caller identity: a trusted forwarder (control plane)
	// may act on behalf of the original broker via on_behalf_of. Capture the raw
	// peer CN first so the freeze check below can also test the forwarder's own
	// identity (#203).
	peerCN := caller
	caller, ok := resolveCaller(caller, req.OnBehalfOf, forwarders)
	if !ok {
		http.Error(w, "on_behalf_of not allowed for this caller", http.StatusForbidden)
		return
	}
	// The resolved caller (the mTLS CN, or on_behalf_of for a trusted forwarder)
	// is written verbatim into the audit record's Caller field on the denial,
	// error and dry-run paths below — before authorizeIntent's own caller check
	// runs. Reject token-stream separators here so a whitespace-laden on_behalf_of
	// cannot plant a misleading attribution in the tamper-evident log. Validating
	// the resolved value covers both on_behalf_of and the raw CN in one place.
	if signer.HasUnsafeTokenChar(caller) {
		http.Error(w, "invalid caller identity: control or whitespace characters not allowed", http.StatusBadRequest)
		return
	}

	// #143: for callers opted into require_verified_end_user, re-validate the
	// forwarded end-user OIDC bearer and derive end_user/end_user_groups from the
	// verified JWT, so a compromised broker cannot stamp an arbitrary identity into
	// the cert KeyID or the audit trail (THREAT_MODEL gap #2). Runs BEFORE the
	// freeze check (the kill switch then tests the verified end user) and before
	// the ssh/k8s split (both branches read the overwritten req.EndUser/Groups).
	// Fail-closed: a gated caller that cannot be verified is denied, and the
	// denial is audited (Caller is the mTLS-derived, trustworthy identity).
	if err := s.rederiveEndUser(r.Context(), callers, caller, &req); err != nil {
		signRequestsTotal.With("end-user-unverified").Inc()
		if aerr := s.appendAudit(audit.Entry{
			Caller:  caller,
			Host:    req.Host,
			Outcome: "end_user_unverified",
			Err:     err.Error(),
		}); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, "end-user identity could not be verified", http.StatusForbidden)
		return
	}

	// Kill switch (#117): a frozen caller CN or end user gets no new certificate.
	// Checked before the ssh/k8s split so it covers one-shot, session open, and
	// every session-exec preflight — all of which reach /v1/sign. caller and
	// req.EndUser are both charset-checked above (req.EndUser possibly re-derived
	// from the verified token just above), so they are safe to audit; subj comes
	// from the freeze set (added via a charset-validated /v1/freeze), so it is
	// safe to audit even when the raw peer CN triggered the freeze (#203).
	if subj, frozen := s.frozenSubject(peerCN, caller, req.EndUser); frozen {
		signRequestsTotal.With("frozen-denied").Inc()
		if aerr := s.appendAudit(audit.Entry{
			Caller:  caller,
			Host:    req.Host,
			Outcome: "frozen_denied",
			Err:     fmt.Sprintf("frozen: %s=%s", subj.Kind, subj.Value),
		}); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, "subject is frozen", http.StatusForbidden)
		return
	}

	// Kubernetes target: separate descriptor, group table, and audit shape.
	if req.TargetType == signer.TargetTypeK8s {
		s.handleSignK8s(w, r, caller, req, isForwarder, selfApproves, effectiveApproved, local, callers)
		return
	}

	pub, err := signer.ParsePublicKey(req.PublicKey)
	if err != nil {
		http.Error(w, "invalid pubkey", http.StatusBadRequest)
		return
	}

	// Verify group access before Resolve: if the caller has a group restriction,
	// the requested host must belong to one of its groups.
	if hostSet, restricted := signer.HostSetForCaller(caller, hosts, callers); restricted {
		if _, ok := hostSet[req.Host]; !ok {
			if aerr := s.auditEmission(caller, req, hosts, 0, "denied", nil, fmt.Errorf("host %q outside group for %q", req.Host, caller)); aerr != nil {
				writeAuditUnavailable(w)
				return
			}
			http.Error(w, "host not authorised", http.StatusForbidden)
			return
		}
	}

	in := signer.Intent{
		Caller:         caller,
		Host:           req.Host,
		Role:           req.Role,
		Purpose:        req.Purpose,
		SessionMode:    req.SessionMode,
		Command:        req.Command,
		RequestedTTL:   time.Duration(req.TTLSeconds) * time.Second,
		PublicKey:      pub,
		Sudo:           req.Sudo,
		SudoUser:       req.SudoUser,
		PTY:            req.PTY,
		FileTransfer:   req.FileTransfer,
		DryRun:         req.DryRun,
		Preflight:      req.Preflight,
		Approved:       effectiveApproved,
		EndUser:        req.EndUser,
		EndUserGroups:  req.EndUserGroups,
		EndUserContext: req.EndUserContext,
	}
	issued, err := local.SignIntent(r.Context(), in)
	if err != nil {
		// A CA-backend failure (ssh-agent dial, AKV sign, missing envelope key)
		// after the policy allowed the intent is an infrastructure error, not a
		// policy decision (#465, SSH sibling of the k8s mint path): audit it as
		// "error" with the backend's detail (operator-side), log it, and answer
		// 502 with the generic message so the agent socket path and vault
		// details never reach the broker or the model. The broker maps 5xx to
		// ErrSignerUnavailable and audits "error" too.
		var ce *signer.CASignError
		if errors.As(err, &ce) {
			log.Printf("signer: certificate signing failed for caller %q on host %q: %v", caller, req.Host, ce.Detail)
			if aerr := s.auditEmission(caller, req, hosts, 0, "error", nil, ce.Detail); aerr != nil {
				writeAuditUnavailable(w)
				return
			}
			http.Error(w, ce.Error(), http.StatusBadGateway)
			return
		}
		if aerr := s.auditEmission(caller, req, hosts, 0, "denied", nil, err); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	// Persist the certificate result FIRST: respondSignResult returns true only
	// when a certificate was issued AND its "issued" record durably committed. The
	// self-approval marker and the approve-and-learn waiver are state-changing (the
	// waiver is written through to state_db and survives a restart), so they must
	// run only after that gate — otherwise a request whose issuance is denied by
	// fail-closed audit still leaves a durable approval-bypass behind (#222).
	if !s.respondSignResult(w, caller, req, hosts, issued) {
		return
	}
	// #118: record a self-approval distinctly — four-eyes was deliberately waived
	// for this opted-in caller (the same human requested and approved in-chat).
	// Best-effort supplementary marker, ordered after the committed "issued" record.
	if selfApproves && !isForwarder && req.Approved && issued.Decision != nil && issued.Decision.RequireApproval {
		_ = s.appendAudit(audit.Entry{Caller: caller, Host: req.Host, Outcome: "self_approved"})
	}
	// Approve-and-learn: mint a TTL'd approval waiver after an approved, issued
	// sign that requested it. Scoped to the effective caller/end-user/elevation,
	// honoured only from a trusted forwarder (like Approved), so a broker can
	// neither self-approve nor self-learn.
	if isForwarder && req.LearnTTLSeconds > 0 {
		s.maybeLearnWaiver(caller, req, issued)
	}
}

// respondSignResult audits the signing result and writes the HTTP response.
// Covers three cases: dry-run, approval-required, and cert issued. It returns
// true only in the last case AND only once the "issued" record has durably
// committed, so the caller can gate state-changing follow-ups (the self-approval
// marker and the approve-and-learn waiver) on an issuance that actually happened.
func (s *server) respondSignResult(w http.ResponseWriter, caller string, req signer.WireRequest, hosts signer.PolicyTable, issued *signer.Issued) bool {
	// Dry-run: no cert issued; only the decision is returned and audited.
	if req.DryRun {
		outcome := "dry_run_allowed"
		if issued.Decision != nil && !issued.Decision.Allowed {
			outcome = "dry_run_denied"
		}
		if aerr := s.auditEmission(caller, req, hosts, 0, outcome, issued.Decision, nil); aerr != nil {
			writeAuditUnavailable(w)
			return false
		}
		// Envelope rides the dry-run response: a sealed host's session-exec
		// preflight IS a dry-run, and the envelope is its product (#144). Empty for
		// every non-sealed intent.
		writeJSON(w, http.StatusOK, signer.WireResponse{Decision: issued.Decision, Envelope: issued.Envelope})
		return false
	}

	// No certificate but allowed: the operation requires human approval and has
	// not been approved yet. Return the decision (empty cert) so the control
	// plane can orchestrate approval.
	if issued.Certificate == nil {
		if aerr := s.auditEmission(caller, req, hosts, 0, "approval-required", issued.Decision, nil); aerr != nil {
			writeAuditUnavailable(w)
			return false
		}
		writeJSON(w, http.StatusOK, signer.WireResponse{Decision: issued.Decision})
		return false
	}

	// Issuance gate: if the "issued" record cannot be persisted in fail-closed
	// mode, deny — the certificate is never written to the response, so no action
	// can proceed downstream.
	if aerr := s.auditEmission(caller, req, hosts, issued.Serial, "issued", issued.Decision, nil); aerr != nil {
		writeAuditUnavailable(w)
		return false
	}
	writeJSON(w, http.StatusOK, signer.WireResponse{
		Certificate:     string(ssh.MarshalAuthorizedKey(issued.Certificate)),
		Serial:          issued.Serial,
		ElevationPrefix: issued.ElevationPrefix,
		Decision:        issued.Decision,
	})
	return true
}

// handleHosts serves GET /v1/hosts: returns the connectivity data for the
// hosts accessible to the caller. Callers with a group restriction receive
// only hosts whose groups field intersects with their allowed_groups.
// Does not expose policy data (principal, source_address, allowed_callers).
func (s *server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}

	_, hosts, callers, forwarders := s.snapshot()

	// A trusted forwarder can request the list on behalf of a broker
	// (X-On-Behalf-Of header) so that group filtering matches the broker.
	peerCN := caller
	caller, ok := resolveCaller(caller, r.Header.Get(signer.HeaderOnBehalfOf), forwarders)
	if !ok {
		http.Error(w, "on_behalf_of not allowed for this caller", http.StatusForbidden)
		return
	}

	// Kill switch (#117): a frozen caller sees no connectivity, so it cannot even
	// discover hosts to attempt. Also test the raw peer CN so freezing a trusted
	// forwarder (whose traffic is always on_behalf_of) blocks discovery (#203). A
	// match means the value was charset-validated when frozen, so subj is safe to
	// audit.
	if subj, frozen := s.frozenSubject(peerCN, caller, ""); frozen {
		// Always 403 (frozen, not rate-limited); the budget only decides
		// whether this denial is audited (#828).
		if s.admitFrozenDenialAudit(subj) {
			// Best-effort: GET /v1/hosts is a read; a broken log must not turn host
			// discovery into a 500 (only the sign path fails closed).
			_ = s.appendAudit(audit.Entry{
				Caller:  caller,
				Outcome: "frozen_denied",
				Err:     fmt.Sprintf("frozen: %s=%s", subj.Kind, subj.Value),
			})
		}
		http.Error(w, "subject is frozen", http.StatusForbidden)
		return
	}

	result := make(map[string]signer.WireHostInfo, len(hosts))
	for name, hp := range hosts {
		result[name] = signer.WireHostInfo{
			Addr:              hp.Addr,
			User:              hp.User,
			HostKey:           hp.HostKey,
			Jump:              hp.Jump,
			RequirePQKex:      hp.RequirePQKex,
			AllowSudo:         hp.AllowSudo,
			AllowPTY:          hp.AllowPTY,
			AllowFileTransfer: hp.AllowFileTransfer,
			Groups:            hp.Groups,
		}
	}

	// Filter by groups if the caller has a restriction.
	if hostSet, restricted := signer.HostSetForCaller(caller, hosts, callers); restricted {
		for name := range result {
			if _, ok := hostSet[name]; !ok {
				delete(result, name)
			}
		}
	}

	// Per-host allowed_callers filter: a broker must only see connectivity for
	// hosts it could actually obtain a certificate for. Resolve (/v1/sign)
	// enforces allowed_callers via callerAllowed; without the same filter here,
	// /v1/hosts would leak addr/user/host_key/topology of hosts the CN is
	// forbidden to use (the group filter alone is default-open for unlisted CNs).
	for name := range result {
		if hp, ok := hosts[name]; ok && !hp.AllowsCaller(caller) {
			delete(result, name)
		}
	}

	writeJSON(w, http.StatusOK, result)
}

// handleReload serves POST /v1/reload: re-reads the config file and hot-swaps
// the host policy, the global TTL, and the CA key. Only CNs in reload_callers
// may invoke it. If the new config is invalid, the previous state is preserved
// and 500 is returned.
func (s *server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}

	s.mu.RLock()
	_, allowed := s.reloadCN[caller]
	s.mu.RUnlock()
	if !allowed {
		if !s.admitDenial(w, caller) {
			return
		}
		s.auditReload(caller, 0, "reload-denied", fmt.Errorf("caller not authorised"))
		http.Error(w, "not authorised to reload", http.StatusForbidden)
		return
	}

	n, warnings, err := s.reloadWarn()
	if err != nil {
		s.auditReload(caller, 0, "reload-failed", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.auditReload(caller, n, "reloaded", nil)
	resp := map[string]any{"status": "ok", "hosts": n}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusOK, resp)
}

// auditReload records a reload operation in the audit log.
func (s *server) auditReload(caller string, hosts int, outcome string, err error) {
	e := audit.Entry{
		Caller:  caller,
		Command: fmt.Sprintf("reload hosts=%d", hosts),
		Outcome: outcome,
	}
	if err != nil {
		e.Err = err.Error()
	}
	// Best-effort: the reload has already applied by the time this records it.
	_ = s.appendAudit(e)
}

// requireReloadCN authenticates a mutation request and checks the CN is in
// reload_callers. On failure it writes the response and returns ok=false. The
// route pattern already scopes the method.
func (s *server) requireReloadCN(w http.ResponseWriter, r *http.Request) (string, bool) {
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return "", false
	}
	s.mu.RLock()
	_, allowed := s.reloadCN[caller]
	s.mu.RUnlock()
	if !allowed {
		http.Error(w, "not authorised", http.StatusForbidden)
		return "", false
	}
	return caller, true
}

// freezeRequest is the POST /v1/freeze and /v1/unfreeze body.
type freezeRequest struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason,omitempty"`
	// AllowVolatile lets a freeze be accepted even when the signer has no state_db
	// and the freeze would be lost on restart (fail-open). Off by default, so a
	// volatile freeze is refused unless the operator opts in (broker-ctl freeze
	// --volatile). Ignored on /v1/unfreeze.
	AllowVolatile bool `json:"allow_volatile,omitempty"`
}

// decodeFreezeSubject reads and validates a freeze subject from the request
// body. The value and reason are rejected if they carry control/whitespace so a
// forged token cannot splice into the audit stream (auditFreeze writes them as
// key=value tokens). Also returns whether the caller opted into a volatile
// freeze. Returns ok=false with the response already written.
func (s *server) decodeFreezeSubject(w http.ResponseWriter, r *http.Request) (subj signer.FreezeSubject, reason string, allowVolatile, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req freezeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return signer.FreezeSubject{}, "", false, false
	}
	if !signer.ValidFreezeKind(req.Kind) {
		http.Error(w, "invalid kind (caller|end_user|session_id|serial)", http.StatusBadRequest)
		return signer.FreezeSubject{}, "", false, false
	}
	if req.Value == "" || signer.HasUnsafeTokenChar(req.Value) || signer.HasUnsafeTokenChar(req.Reason) {
		http.Error(w, "invalid value or reason: empty, control or whitespace characters not allowed", http.StatusBadRequest)
		return signer.FreezeSubject{}, "", false, false
	}
	return signer.FreezeSubject{Kind: req.Kind, Value: req.Value}, req.Reason, req.AllowVolatile, true
}

// canonicalFreezeSerial parses a serial freeze value as a base-10 uint64 and
// returns its canonical decimal spelling, so '0012345' is stored as '12345' and
// a hex or signed spelling is refused instead of being stored as a freeze that
// matches no certificate (#647).
func canonicalFreezeSerial(v string) (string, bool) {
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return "", false
	}
	return strconv.FormatUint(n, 10), true
}

// handleFreeze serves POST /v1/freeze: freeze a subject so it gets no new
// certificate (/v1/sign) and no connectivity (/v1/hosts), and brokers kill its
// live sessions. reload_callers only. Freezing a caller/end_user also revokes
// that subject's runtime grants and approve-and-learn waivers.
func (s *server) handleFreeze(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireReloadCN(w, r)
	if !ok {
		return
	}
	subj, reason, allowVolatile, ok := s.decodeFreezeSubject(w, r)
	if !ok {
		return
	}
	if subj.Kind == signer.FreezeSerial {
		v, valid := canonicalFreezeSerial(subj.Value)
		if !valid {
			http.Error(w, "serial must be a decimal certificate serial", http.StatusBadRequest)
			return
		}
		subj.Value = v
	}
	// Without a state_db the freeze lives only in memory and vanishes on restart —
	// a subject the operator blocked silently regains access (fail-open). Refuse
	// unless the caller explicitly accepts that (allow_volatile / --volatile).
	if s.freezes.Volatile() && !allowVolatile {
		http.Error(w, "freeze would be volatile: the signer has no state_db, so this freeze is lost on restart. Configure state_db, or resend with allow_volatile to accept a memory-only freeze.", http.StatusConflict)
		return
	}
	// Serialise freeze mutations with the other config mutations so the freeze
	// and its grant revocation apply as one step.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	newly, err := s.freezes.Add(subj, reason, caller, time.Now())
	// INSERT failure: nothing frozen. ErrFreezeNotDurable (#353): freeze is live
	// in memory (and usually in the WAL) but not yet power-loss-durable — still
	// revoke grants and audit, then surface the durability error.
	if err != nil && !errors.Is(err, signer.ErrFreezeNotDurable) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	revoked, gerr := s.grants.RevokeForSubject(subj.Kind, subj.Value)
	s.auditFreeze(caller, "frozen", subj, reason, revoked, gerr)
	if err != nil {
		// Subject is frozen for this process; tell the operator durability lagged.
		http.Error(w, fmt.Sprintf("subject frozen (enforced), but durability checkpoint failed: %v", err), http.StatusInternalServerError)
		return
	}
	if gerr != nil {
		http.Error(w, fmt.Sprintf("subject frozen, but revoking its grants failed: %v", gerr), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "newly_frozen": newly, "grants_revoked": revoked})
}

// handleUnfreeze serves POST /v1/unfreeze: release a previously frozen subject.
// reload_callers only.
func (s *server) handleUnfreeze(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireReloadCN(w, r)
	if !ok {
		return
	}
	subj, _, _, ok := s.decodeFreezeSubject(w, r)
	if !ok {
		return
	}
	// A serial freeze is stored canonically (#647), so unfreeze the canonical
	// spelling; an entry stored verbatim before that is still removable by the
	// spelling it was frozen with.
	raw := subj
	if subj.Kind == signer.FreezeSerial {
		if v, valid := canonicalFreezeSerial(subj.Value); valid {
			subj.Value = v
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	existed, err := s.freezes.Remove(subj)
	if err == nil && !existed && raw != subj {
		if existed, err = s.freezes.Remove(raw); existed {
			subj = raw
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Defense in depth (#354): strip any residual subject-scoped grants a prior
	// freeze revoke may have left behind, so unfreeze never re-widens policy.
	if _, gerr := s.grants.RevokeForSubject(subj.Kind, subj.Value); gerr != nil {
		http.Error(w, fmt.Sprintf("subject unfrozen, but sweeping residual grants failed: %v", gerr), http.StatusInternalServerError)
		return
	}
	s.auditFreeze(caller, "unfrozen", subj, "", 0, nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "was_frozen": existed})
}

// handleRevocations serves GET /v1/revocations: the current freeze set, for
// brokers to poll and kill matching live sessions. Any authenticated mTLS caller
// may read it (operational data the broker needs), but provenance is admin-only:
// the free-text reason and the freezing admin's CN are dropped for ordinary
// brokers, which need only the subject (kind+value) to match sessions. Only the
// reload_callers tier — which can already freeze/unfreeze — sees the full record.
func (s *server) handleRevocations(w http.ResponseWriter, r *http.Request) {
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	entries := s.freezes.List()
	s.mu.RLock()
	_, admin := s.reloadCN[caller]
	s.mu.RUnlock()
	if !admin {
		redacted := make([]signer.FrozenEntry, len(entries))
		for i, e := range entries {
			redacted[i] = signer.FrozenEntry{FreezeSubject: e.FreezeSubject, FrozenAt: e.FrozenAt}
		}
		entries = redacted
	}
	writeJSON(w, http.StatusOK, entries)
}

// auditFreeze records a freeze/unfreeze in the audit log. subj.Value and reason
// are charset-validated by decodeFreezeSubject, so the key=value stream stays
// unambiguous.
func (s *server) auditFreeze(caller, outcome string, subj signer.FreezeSubject, reason string, grantsRevoked int, err error) {
	cmd := fmt.Sprintf("%s kind=%s value=%s", outcome, subj.Kind, subj.Value)
	if outcome == "frozen" {
		cmd += fmt.Sprintf(" grants_revoked=%d", grantsRevoked)
	}
	if reason != "" {
		cmd += " reason=" + reason
	}
	e := audit.Entry{Caller: caller, Command: cmd, Outcome: outcome}
	if err != nil {
		e.Err = err.Error()
	}
	// Best-effort: the freeze/unfreeze has already applied by the time this runs.
	_ = s.appendAudit(e)
}

// signRequestsTotal counts /v1/sign requests by outcome. Fed by auditEmission
// (the single audit funnel) plus the rate-limit rejection, which is counted
// here but deliberately not audited.
var signRequestsTotal = monitor.GetCounterVec("signer_sign_requests_total",
	"POST /v1/sign requests by outcome.", "outcome")

// errAuditUnavailable is returned by the audit helpers when audit_fail_mode is
// "closed" (the default) and the tamper-evident log cannot be written. On the
// sign path it turns into a 500 and no certificate is issued.
var errAuditUnavailable = errors.New("audit unavailable")

// writeAuditUnavailable records the blocked action and writes the 500 an audited
// sign path returns when fail-closed mode cannot persist the outcome.
// maxIdentifierLen bounds the identity/intent identifiers of a /v1/sign
// request (host, end_user, sudo_user, k8s_* …). Host names are at most 253
// bytes and OIDC subjects are short; the cap keeps a hostile value out of the
// signed audit log's metadata fields (#572).
const maxIdentifierLen = 1024

func writeAuditUnavailable(w http.ResponseWriter) {
	audit.RecordBlocked()
	http.Error(w, "audit unavailable", http.StatusInternalServerError)
}

// auditEmission is the single audit funnel for /v1/sign (SSH). It returns an
// error in fail-closed mode when the log cannot be written, so the caller denies
// the request (no cert leaves the signer) — the load-bearing gate for
// "no signed audit record, no action" across one-shot and session issuance.
func (s *server) auditEmission(caller string, req signer.WireRequest, hosts signer.PolicyTable, serial uint64, outcome string, dec *signer.DecisionInfo, err error) error {
	signRequestsTotal.With(outcome).Inc()
	cmd := "role=" + req.Role + " purpose=" + req.Purpose
	if req.SessionMode != "" {
		cmd += " session_mode=" + req.SessionMode
	}
	if req.EndUser != "" {
		cmd += " user=" + req.EndUser
	}
	if req.EndUserContext != "" {
		cmd += " ctx=" + req.EndUserContext
	}
	if req.Sudo {
		u := req.SudoUser
		if u == "" {
			u = "root"
		}
		cmd += " elev=sudo:" + u
	}
	if req.PTY {
		cmd += " pty=1"
	}
	if req.FileTransfer {
		cmd += " ft=1"
	}
	// Use the real address (FQDN) and policy metadata instead of the logical
	// name, which does not uniquely identify the target in the log. On an
	// unknown host the raw req.Host is the only name available; it passed the
	// charset gate at the top of handleSign, but guard the fallback anyway in
	// case a future caller bypasses that gate.
	host := req.Host
	var user, principal string
	if hp, ok := hosts[req.Host]; ok {
		host = hp.Addr
		user = hp.User
		principal = hp.Principal
	} else {
		host = safeAuditHost(host)
	}
	e := audit.Entry{
		Caller:         caller,
		EndUserContext: req.EndUserContext,
		Host:           host,
		User:           user,
		Principal:      principal,
		Command:        cmd,
		Serial:         serial,
		Outcome:        outcome,
	}
	if dec != nil {
		e.PolicyRule = dec.MatchedRule
		e.Warning = dec.Warning
	}
	if err != nil {
		e.Err = err.Error()
	}
	return s.appendAudit(e)
}

// writeJSON serialises v as JSON with the given HTTP status code.
// Errors writing the response body are logged but cannot be remediated once
// headers are sent.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(b)
}

// parseConfig unmarshals config bytes and materialises derived fields (Listen
// default, per-host MaxTTL from seconds). Shared by loadConfig (startup/reload)
// and the policy-mutation path, which validates edited bytes before persisting.
func parseConfig(b []byte) (*Config, error) {
	var c Config
	if err := confcheck.Strict(b, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" {
		c.Listen = ":9443"
	}
	for name, hp := range c.Hosts {
		if hp.MaxTTLSeconds > 0 {
			hp.MaxTTL = time.Duration(hp.MaxTTLSeconds) * time.Second
			c.Hosts[name] = hp
		}
	}
	return &c, nil
}
