package signer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrSignerUnavailable indicates the signing service could not be reached or
// returned a server error (transport failure or HTTP 5xx) — an infrastructure
// problem, not an authorization decision. Callers (e.g. the HTTP frontend) can
// map it to 502 instead of 403. A 4xx rejection is a policy/authorization
// denial and is returned as a plain error (not wrapped in this sentinel).
var ErrSignerUnavailable = errors.New("signing service unavailable")

// ErrRateLimited indicates the signing service answered 429: the caller's
// per-CN sign budget (sign_rate_limit_per_min) is exhausted. It is neither an
// outage nor a policy decision; callers relay it as 429 with the Retry-After
// hint and, like the signer itself, do not audit it (#464, #662). The concrete
// error is a *RateLimitedError.
var ErrRateLimited = errors.New("signing service rate limit exceeded")

// RateLimitedError is the error returned for a signer 429. RetryAfter is the
// signer's Retry-After header verbatim ("" when absent); Msg is its body text.
type RateLimitedError struct {
	RetryAfter string
	Msg        string
}

func (e *RateLimitedError) Error() string {
	if e.Msg == "" {
		return ErrRateLimited.Error()
	}
	return ErrRateLimited.Error() + ": " + e.Msg
}

// Is makes errors.Is(err, ErrRateLimited) hold for a *RateLimitedError.
func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }

// WireRequest is the body of POST /v1/sign. It does not include Caller: the
// service derives it from the mTLS client certificate (not assertable by the
// broker).
type WireRequest struct {
	Host        string `json:"host"`
	Role        string `json:"role"`
	Purpose     string `json:"purpose"`
	SessionMode string `json:"session_mode,omitempty"` // exec|shell|pty for session intents
	Command     string `json:"command,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
	PublicKey   string `json:"public_key,omitempty"` // authorized_keys line of the ephemeral pubkey (SSH only)

	// Kubernetes target. TargetType "k8s" selects the cluster path; the action
	// fields are flat (no nested struct) to keep the wire simple, and Command
	// carries the action's canonical string form (the signer recomputes it and
	// rejects a mismatch). Absent/"ssh" = the SSH path (public_key required).
	TargetType   string `json:"target_type,omitempty"`
	K8sVerb      string `json:"k8s_verb,omitempty"`
	K8sResource  string `json:"k8s_resource,omitempty"`
	K8sGroup     string `json:"k8s_group,omitempty"`
	K8sNamespace string `json:"k8s_namespace,omitempty"`
	K8sName      string `json:"k8s_name,omitempty"`

	// Elevation (sudo NOPASSWD).
	Sudo     bool   `json:"sudo,omitempty"`
	SudoUser string `json:"sudo_user,omitempty"` // empty = root

	// PTY: requests permit-pty in the certificate.
	PTY bool `json:"pty,omitempty"`

	// FileTransfer marks the request as a file transfer (ssh_put_file /
	// ssh_get_file); the host policy must have allow_file_transfer=true.
	FileTransfer bool `json:"file_transfer,omitempty"`

	// DryRun: resolves the policy and returns the decision without issuing a
	// usable cert.
	DryRun bool `json:"dry_run,omitempty"`

	// Preflight marks a dry-run that authorises an imminent execution. It is used
	// by the control plane to apply execution guardrails even though no cert is
	// issued.
	Preflight bool `json:"preflight,omitempty"`

	// OnBehalfOf: CN of the broker on whose behalf a trusted forwarder (control
	// plane) is acting. The signer honours this only if the mTLS CN is in
	// trusted_forwarders.
	OnBehalfOf string `json:"on_behalf_of,omitempty"`

	// Approved: the operation (which requires approval) has already been approved.
	// Honoured only from a trusted forwarder.
	Approved bool `json:"approved,omitempty"`

	// End-user identity, asserted by the broker (authenticated via mTLS).
	// EndUser feeds traceability; EndUserGroups, if non-nil, activates per-user
	// RBAC in the signer.
	//
	// EndUserGroups deliberately has NO omitempty: the nil-vs-empty distinction
	// is load-bearing. nil = no end-user identity asserted (stdio/mTLS) → per-user
	// RBAC not applied; non-nil empty []string{} = an authenticated user with zero
	// groups → deny every host. With omitempty, encoding/json drops a length-0
	// slice entirely (nil and empty both vanish), so a deny-all decision computed
	// by the OIDC verifier would arrive at the signer as nil = unrestricted — the
	// exact inverse of the intended decision. Keep it serialised: nil→null→nil,
	// []→[]→non-nil-empty.
	EndUser       string   `json:"end_user,omitempty"`
	EndUserGroups []string `json:"end_user_groups"`
	// EndUserContext is the attribution context derived from the end user's
	// token (oauth.context_claim, e.g. an ASP sandbox_id). Broker-asserted like
	// EndUser; for callers with require_verified_end_user the signer re-derives
	// it from the verified JWT. Feeds the KeyID and audit only.
	EndUserContext string `json:"end_user_context,omitempty"`

	// BearerToken is the raw OIDC bearer the end user presented to the HTTP
	// frontend, forwarded so a signer configured with end_user_oidc can
	// re-validate the end-user identity itself (#143) for callers with
	// require_verified_end_user. It is a SECRET: it travels only over the
	// mTLS broker→(control-plane→)signer channel, is bounded by the existing 64
	// KiB body cap, and must NEVER be logged or written to an audit record. The
	// control plane strips it before persisting a pending approval to state_db —
	// it is held in memory only across an approval wait (see internal/control).
	BearerToken string `json:"bearer_token,omitempty"`

	// Approve-and-learn: a request for the signer to mint a TTL'd approval waiver
	// for this approved command, elevation, caller, and end-user scope. Honoured
	// ONLY from a trusted forwarder (the control plane), exactly like Approved.
	// LearnApprover/LearnApprovalID are audit metadata carried from the approval
	// that authorised the learning.
	LearnTTLSeconds int    `json:"learn_ttl_seconds,omitempty"`
	LearnApprover   string `json:"learn_approver,omitempty"`
	LearnApprovalID string `json:"learn_approval_id,omitempty"`
}

// SignCommandLen is the longest command the sign endpoints are sized for. It
// mirrors broker.MaxInputLen, which this package cannot import (the broker
// imports it); TestSignBodyLimitCoversMaxInputLen in internal/broker fails if
// the two drift apart.
const SignCommandLen = 64 * 1024

// SignOtherFieldsLen budgets every field of a WireRequest except Command, key
// names and punctuation included: identifiers (each at most 1 KiB, and 6 bytes
// of JSON per byte at worst), the public key, the end-user groups, the bearer
// token. 64 KiB is the whole body limit these endpoints had before #885, so no
// request that fitted then is refused now.
const SignOtherFieldsLen = 64 * 1024

// MaxSignBodyBytes caps the body of POST /v1/sign, on the signer and on the
// control plane relay alike. Go's encoder writes <, > and & as <, >,
// & (6 bytes), and a control character or an invalid UTF-8 byte also
// takes 6, so the command alone can take 6 * 64 KiB = 384 KiB; the other
// fields add 64 KiB: 448 KiB in all. Clients of this repo encode without HTML
// escaping, but an older broker still escapes, so the limit keeps covering the
// worst case.
const MaxSignBodyBytes = 6*SignCommandLen + SignOtherFieldsLen

// marshalSignRequest encodes a request the way the services read it, without
// HTML escaping (a command dense in <, > and & stays 1 byte per character).
func marshalSignRequest(wr WireRequest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ReadSignRequest reads and decodes a /v1/sign body under MaxSignBodyBytes. On
// failure it has already answered: 413 naming the limit for an oversized body,
// 400 "invalid request" for anything else that does not parse.
func ReadSignRequest(w http.ResponseWriter, r *http.Request) (WireRequest, bool) {
	var req WireRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxSignBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, fmt.Sprintf("request body too large: the limit is %d bytes (enough for a command of %d bytes however it is escaped)", MaxSignBodyBytes, SignCommandLen), http.StatusRequestEntityTooLarge)
			return req, false
		}
		http.Error(w, "invalid request", http.StatusBadRequest)
		return req, false
	}
	return req, true
}

// WireResponse is the service response to /v1/sign.
type WireResponse struct {
	Certificate string `json:"certificate,omitempty"` // authorized_keys line of the cert (empty in dry-run)
	Serial      uint64 `json:"serial,omitempty"`
	// ElevationPrefix is the prefix to prepend in persistent sessions.
	// Empty in one-shot (the prefix is already in the cert's force-command).
	ElevationPrefix string `json:"elevation_prefix,omitempty"`
	// K8sToken is the short-lived bound ServiceAccount token minted for a
	// Kubernetes intent (the k8s analogue of Certificate). K8sTokenExpiry is
	// its RFC 3339 expiry.
	K8sToken       string    `json:"k8s_token,omitempty"`
	K8sTokenExpiry time.Time `json:"k8s_token_expiry,omitempty"`
	// Decision is populated in dry-run (empty Certificate) and optionally in
	// normal issuance for traceability.
	Decision *DecisionInfo `json:"decision,omitempty"`
	// Envelope is the signed per-command authorization for a sealed_exec host
	// (#144), returned on the session-exec preflight. The broker sends it as the
	// SSH channel command; the shim on the host verifies it against a pinned
	// public key before running anything. Empty for every other intent — its
	// presence is what tells the broker the host is sealed. Not a secret: it
	// authorises exactly one already-policy-allowed command, once, until expiry.
	Envelope string `json:"envelope,omitempty"`
}

// WireClusterInfo is the connectivity data for a Kubernetes cluster returned
// by GET /v1/clusters. Like WireHostInfo it carries only what the broker needs
// to reach the API server (all public material — the CA PEM inlined from the
// signer's ca_cert path); the token_file, SA bindings, and rules stay in the
// signer.
type WireClusterInfo struct {
	APIServer      string        `json:"api_server"`
	CACertPEM      string        `json:"ca_cert_pem"`
	Groups         []string      `json:"groups,omitempty"`
	ExtraResources []ResourceDef `json:"extra_resources,omitempty"`
	// RequirePQKex: the broker must negotiate a post-quantum hybrid key
	// exchange over TLS 1.3 with this cluster's API server or fail the call
	// (#877).
	RequirePQKex bool `json:"require_pq_kex,omitempty"`
}

// ResourceDef is the wire alias for a k8s resource definition, so the broker
// can normalize an action's group against the same table the signer uses
// without importing internal/k8s from the wire layer. Mirror of
// k8s.ResourceDef.
type ResourceDef struct {
	Resource   string `json:"resource"`
	Group      string `json:"group,omitempty"`
	Version    string `json:"version"`
	Kind       string `json:"kind"`
	Namespaced bool   `json:"namespaced"`
}

// ClusterInfo is the broker's internal representation of a cluster's
// connectivity data received from the signer.
type ClusterInfo struct {
	APIServer      string
	CACertPEM      string
	Groups         []string
	ExtraResources []ResourceDef
	RequirePQKex   bool
}

// WireHostInfo contains the connectivity and capability data for a host as
// returned by GET /v1/hosts. It does not include internal policy data
// (principal, source_address, etc.) — those remain exclusive to the signer.
type WireHostInfo struct {
	Addr    string `json:"addr"`
	User    string `json:"user"`
	HostKey string `json:"host_key"`
	Jump    string `json:"jump,omitempty"`
	// RequirePQKex: the broker must negotiate the post-quantum hybrid key
	// exchange with this host or fail the connection (#864).
	RequirePQKex bool `json:"require_pq_kex,omitempty"`
	// Capabilities: tells the broker (and the model) which operations are allowed.
	AllowSudo         bool `json:"allow_sudo,omitempty"`
	AllowPTY          bool `json:"allow_pty,omitempty"`
	AllowFileTransfer bool `json:"allow_file_transfer,omitempty"`
	// Groups are the RBAC groups the host belongs to, so the broker can filter
	// the host list it shows to an end user by the user's OIDC groups —
	// consistent with the per-user check the signer applies at signing time.
	// Group names are labels, not secrets; the broker already asserts
	// end_user_groups, so it sits at the same trust level.
	Groups []string `json:"groups,omitempty"`
}

// HostInfo is the broker's internal representation of connectivity and
// capability data received from the signer.
type HostInfo struct {
	Addr              string
	User              string
	HostKey           string
	Jump              string
	RequirePQKex      bool
	AllowSudo         bool
	AllowPTY          bool
	AllowFileTransfer bool
	Groups            []string
}

// Remote delegates signing to the external service via HTTP+mTLS. It can talk
// to the signer directly or to the control plane (same protocol); in the latter
// case a 202 response indicates that the operation is pending human approval and
// the client polls until it is resolved.
type Remote struct {
	client       *http.Client
	url          string
	approvalWait time.Duration // maximum wait time on a 202 (0 = do not wait)
	pollInterval time.Duration // interval between approval polls (0 = defaultPollInterval)
}

// NewRemote creates a client for the signing service.
func NewRemote(url string, tlsCfg *tls.Config, timeout time.Duration) *Remote {
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	return &Remote{
		url:    url,
		client: &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}
}

// SetApprovalWait sets how long the client waits for a human approval to be
// resolved (202 response from the control plane). 0 = do not wait (a 202
// translates to an immediate error).
func (r *Remote) SetApprovalWait(d time.Duration) { r.approvalWait = d }

// SignIntent implements Signer against the remote service.
func (r *Remote) SignIntent(ctx context.Context, in Intent) (*Issued, error) {
	wr := WireRequest{
		Host:           in.Host,
		Role:           in.Role,
		Purpose:        in.Purpose,
		SessionMode:    in.SessionMode,
		Command:        in.Command,
		TTLSeconds:     int(in.RequestedTTL / time.Second),
		Sudo:           in.Sudo,
		SudoUser:       in.SudoUser,
		PTY:            in.PTY,
		FileTransfer:   in.FileTransfer,
		DryRun:         in.DryRun,
		Preflight:      in.Preflight,
		OnBehalfOf:     in.OnBehalfOf,
		Approved:       in.Approved,
		EndUser:        in.EndUser,
		EndUserGroups:  in.EndUserGroups,
		EndUserContext: in.EndUserContext,
		BearerToken:    in.RawToken,

		LearnTTLSeconds: in.LearnTTLSeconds,
		LearnApprover:   in.LearnApprover,
		LearnApprovalID: in.LearnApprovalID,
	}
	if in.TargetType == TargetTypeK8s && in.K8s != nil {
		wr.TargetType = TargetTypeK8s
		wr.K8sVerb = in.K8s.Verb
		wr.K8sResource = in.K8s.Resource
		wr.K8sGroup = in.K8s.Group
		wr.K8sNamespace = in.K8s.Namespace
		wr.K8sName = in.K8s.Name
	} else if in.PublicKey != nil {
		wr.PublicKey = string(ssh.MarshalAuthorizedKey(in.PublicKey))
	}
	body, err := marshalSignRequest(wr)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+"/v1/sign", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building /v1/sign request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: contacting signing service: %v", ErrSignerUnavailable, err)
	}
	defer resp.Body.Close()
	// A2: limit the read from /v1/sign to prevent OOM from oversized responses.
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("reading /v1/sign response: %w", err)
	}
	// 202: operation requires human approval (control plane). Poll for result.
	if resp.StatusCode == http.StatusAccepted {
		var acc struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(rb, &acc); err != nil || acc.ApprovalID == "" {
			return nil, fmt.Errorf("invalid 202 response from control plane")
		}
		return r.pollApproval(ctx, acc.ApprovalID)
	}
	if resp.StatusCode != http.StatusOK {
		// 5xx is an infrastructure failure; 4xx is a policy/authorization denial.
		if resp.StatusCode >= 500 {
			return nil, fmt.Errorf("%w (%d): %s", ErrSignerUnavailable, resp.StatusCode, bytes.TrimSpace(rb))
		}
		// 429: the per-CN sign budget is exhausted — carry Retry-After so the
		// caller can relay it (#662).
		if resp.StatusCode == http.StatusTooManyRequests {
			return nil, &RateLimitedError{RetryAfter: resp.Header.Get("Retry-After"), Msg: string(bytes.TrimSpace(rb))}
		}
		return nil, fmt.Errorf("signing rejected (%d): %s", resp.StatusCode, bytes.TrimSpace(rb))
	}

	var wresp WireResponse
	if err := json.Unmarshal(rb, &wresp); err != nil {
		return nil, fmt.Errorf("invalid response: %w", err)
	}
	return issuedFromWire(in, wresp)
}

// issuedFromWire builds an Issued from a WireResponse, handling the SSH
// (certificate) and k8s (bound token) branches plus the decision-only cases
// (dry-run and approval-required).
func issuedFromWire(in Intent, wr WireResponse) (*Issued, error) {
	if in.TargetType == TargetTypeK8s {
		if in.DryRun || wr.K8sToken == "" {
			return &Issued{Decision: wr.Decision}, nil
		}
		return &Issued{K8sToken: wr.K8sToken, K8sTokenExpiry: wr.K8sTokenExpiry, Serial: wr.Serial, Decision: wr.Decision}, nil
	}
	// Dry-run, or response without certificate (requires approval): decision only
	// — plus the sealed-exec envelope, which IS the product of a session-exec
	// preflight (a dry-run by construction).
	if in.DryRun || wr.Certificate == "" {
		return &Issued{Decision: wr.Decision, Envelope: wr.Envelope}, nil
	}
	cert, err := ParseCertificate(wr.Certificate)
	if err != nil {
		return nil, err
	}
	return &Issued{Certificate: cert, Serial: wr.Serial, ElevationPrefix: wr.ElevationPrefix, Decision: wr.Decision}, nil
}

// HeaderOnBehalfOf carries the broker CN in GET requests (no body) that a
// trusted forwarder (control plane) makes on its behalf.
const HeaderOnBehalfOf = "X-On-Behalf-Of"

// defaultPollInterval is the fixed interval between approval-result polls.
const defaultPollInterval = 2 * time.Second

// maxTransientPolls bounds the consecutive 502/503 answers pollApproval
// tolerates before giving up with the last one (#663).
const maxTransientPolls = 10

// pollApproval queries GET /v1/sign/result/{id} until the request is resolved
// (cert issued after approval), denied/expired, or approvalWait is exhausted.
// Each poll is a short request; the interval between polls is fixed. A 502 or
// 503 is transient — the control plane keeps the approval collectable when the
// signer (or its fail-closed audit log) fails after the human approved — so it
// keeps polling within approvalWait, up to maxTransientPolls consecutive
// transient answers (#663). Any other non-200/202 status is terminal.
func (r *Remote) pollApproval(ctx context.Context, approvalID string) (*Issued, error) {
	if r.approvalWait <= 0 {
		return nil, fmt.Errorf("operation requires human approval (id %s); client is not configured to wait", approvalID)
	}
	interval := r.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	deadline := time.Now().Add(r.approvalWait)
	transient := 0 // consecutive 502/503 answers
	// A ticker reuses one timer instead of allocating a fresh time.After timer on
	// every poll iteration (#215).
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("approval not granted within deadline (id %s)", approvalID)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/sign/result/"+approvalID, nil)
		if err != nil {
			return nil, fmt.Errorf("building poll request: %w", err)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			// The caller's own cancellation/deadline is not a signer outage:
			// keep it errors.Is-matchable but drop the *url.Error (it carries
			// the control-plane URL).
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("querying approval result: %w", ctxErr)
			}
			// Same class as a failed POST /v1/sign (#577/#753): the broker
			// masks it as ErrUpstream and audits it as "error", not "denied"
			// (#811). The full transport error stays in the message for the
			// audit record.
			return nil, fmt.Errorf("%w: querying approval result: %v", ErrSignerUnavailable, err)
		}
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusAccepted:
			transient = 0
			continue // still pending
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusTooManyRequests:
			// 502/503: the control plane could not collect the credential
			// (#663). 429: the signer's rate limit hit the approved forward —
			// the approval stays claimable on the control plane, so this is
			// transient too (#745). Both are bounded by maxTransientPolls and
			// the approval deadline; the poll interval already paces retries.
			transient++
			if transient > maxTransientPolls {
				return nil, fmt.Errorf("approval not granted (%d): %s", resp.StatusCode, bytes.TrimSpace(rb))
			}
			if transient == 1 {
				log.Printf("approval %s: control plane answered %d collecting the result; retrying within the approval wait", approvalID, resp.StatusCode)
			}
			continue
		case http.StatusOK:
			var wr WireResponse
			if err := json.Unmarshal(rb, &wr); err != nil {
				return nil, fmt.Errorf("invalid approval response: %w", err)
			}
			// The approval result carries whichever credential the target needs;
			// dispatch on the response content (a dry-run only when the approval
			// wrapped an executable preflight).
			if wr.K8sToken != "" {
				return &Issued{K8sToken: wr.K8sToken, K8sTokenExpiry: wr.K8sTokenExpiry, Serial: wr.Serial, Decision: wr.Decision}, nil
			}
			if wr.Certificate == "" {
				// Decision-only result: an approved dry-run — including a
				// behaviour-escalated session-exec preflight, whose product is the
				// sealed-exec envelope (#573).
				return &Issued{Decision: wr.Decision, Envelope: wr.Envelope}, nil
			}
			cert, err := ParseCertificate(wr.Certificate)
			if err != nil {
				return nil, err
			}
			return &Issued{Certificate: cert, Serial: wr.Serial, ElevationPrefix: wr.ElevationPrefix, Decision: wr.Decision}, nil
		default:
			return nil, fmt.Errorf("approval not granted (%d): %s", resp.StatusCode, bytes.TrimSpace(rb))
		}
	}
}

// FetchHosts calls GET /v1/hosts on the signer and returns the connectivity
// data for all configured hosts. The broker uses this to build SSH hops; the
// signing policy remains in the signer.
//
// onBehalfOf, if non-empty, is sent in the X-On-Behalf-Of header so that the
// signer filters hosts by the original broker's groups (control plane use case).
// The broker passes "" (acting on its own behalf).
func (r *Remote) FetchHosts(ctx context.Context, onBehalfOf string) (map[string]HostInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/hosts", nil)
	if err != nil {
		return nil, fmt.Errorf("building /v1/hosts request: %w", err)
	}
	if onBehalfOf != "" {
		req.Header.Set(HeaderOnBehalfOf, onBehalfOf)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching host list: %w", err)
	}
	defer resp.Body.Close()
	// A2: limit the read from /v1/hosts to prevent OOM from oversized responses.
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("reading /v1/hosts response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signer returned %d: %s", resp.StatusCode, bytes.TrimSpace(rb))
	}

	var wire map[string]WireHostInfo
	if err := json.Unmarshal(rb, &wire); err != nil {
		return nil, fmt.Errorf("invalid /v1/hosts response: %w", err)
	}

	hosts := make(map[string]HostInfo, len(wire))
	for name, h := range wire {
		hosts[name] = HostInfo{
			Addr:              h.Addr,
			User:              h.User,
			HostKey:           h.HostKey,
			Jump:              h.Jump,
			RequirePQKex:      h.RequirePQKex,
			AllowSudo:         h.AllowSudo,
			AllowPTY:          h.AllowPTY,
			AllowFileTransfer: h.AllowFileTransfer,
			Groups:            h.Groups,
		}
	}
	return hosts, nil
}

// FetchRevocations calls GET /v1/revocations on the signer and returns the
// current freeze set (#117). The broker polls this and force-closes matching
// live sessions. Any authenticated caller may read it.
func (r *Remote) FetchRevocations(ctx context.Context) ([]FrozenEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/revocations", nil)
	if err != nil {
		return nil, fmt.Errorf("building /v1/revocations request: %w", err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching revocations: %w", err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("reading /v1/revocations response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signer returned %d: %s", resp.StatusCode, bytes.TrimSpace(rb))
	}
	var frozen []FrozenEntry
	if err := json.Unmarshal(rb, &frozen); err != nil {
		return nil, fmt.Errorf("invalid /v1/revocations response: %w", err)
	}
	return frozen, nil
}

// FetchClusters calls GET /v1/clusters on the signer and returns the
// connectivity data for the Kubernetes clusters the caller may reach. Like
// FetchHosts, onBehalfOf (when non-empty) is sent in X-On-Behalf-Of so the
// signer filters by the original broker's groups (control plane use case).
func (r *Remote) FetchClusters(ctx context.Context, onBehalfOf string) (map[string]ClusterInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/clusters", nil)
	if err != nil {
		return nil, fmt.Errorf("building /v1/clusters request: %w", err)
	}
	if onBehalfOf != "" {
		req.Header.Set(HeaderOnBehalfOf, onBehalfOf)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching cluster list: %w", err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("reading /v1/clusters response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signer returned %d: %s", resp.StatusCode, bytes.TrimSpace(rb))
	}
	var wire map[string]WireClusterInfo
	if err := json.Unmarshal(rb, &wire); err != nil {
		return nil, fmt.Errorf("invalid /v1/clusters response: %w", err)
	}
	clusters := make(map[string]ClusterInfo, len(wire))
	for name, c := range wire {
		clusters[name] = ClusterInfo{
			APIServer:      c.APIServer,
			CACertPEM:      c.CACertPEM,
			Groups:         c.Groups,
			ExtraResources: c.ExtraResources,
			RequirePQKex:   c.RequirePQKex,
		}
	}
	return clusters, nil
}

// ParseCertificate converts an authorized_keys line into an *ssh.Certificate.
func ParseCertificate(authorizedLine string) (*ssh.Certificate, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedLine))
	if err != nil {
		return nil, fmt.Errorf("parsing certificate: %w", err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("returned key is not a certificate")
	}
	return cert, nil
}

// ParsePublicKey converts an authorized_keys line into an ssh.PublicKey.
func ParsePublicKey(authorizedLine string) (ssh.PublicKey, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedLine))
	if err != nil {
		return nil, fmt.Errorf("parsing pubkey: %w", err)
	}
	return pk, nil
}
