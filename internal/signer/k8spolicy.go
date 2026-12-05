package signer

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/luisgf/infrabroker/internal/k8s"
)

// Target types carried by Intent/WireRequest/audit entries. The empty string
// means SSH (backward compatible: every pre-k8s client sends nothing).
const (
	TargetTypeSSH = "ssh"
	TargetTypeK8s = "k8s"
)

// K8s rule effects.
const (
	K8sEffectAllow           = "allow"
	K8sEffectDeny            = "deny"
	K8sEffectRequireApproval = "require_approval"
)

// Bound-token TTL bounds: the TokenRequest API refuses anything under 600s,
// and 900s keeps the k8s credential inside the same exposure ceiling as the
// SSH certificate cap.
const (
	k8sTokenTTLMin     = 600
	k8sTokenTTLMax     = 900
	k8sTokenTTLDefault = 600
)

// reK8sClusterName constrains cluster names: they share the audit Host field
// and the grants index with SSH host names, so they must be single clean
// tokens.
var reK8sClusterName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

// K8sRule is one structured ActionPolicy rule. At load it is compiled to an
// anchored regex over the canonical action string, so the whole dynamic-policy
// machinery (PolicySet composition, grants, approve-and-learn waivers, the
// recommender) applies to Kubernetes actions unchanged.
//
// Field entries are matched exactly after normalization; "*" means any. Empty
// Namespaces/Names mean any (including "-", the cluster-scoped/no-name
// marker). Effect require_approval implies allow: the action is permitted but
// gated behind human approval.
//
// get and list are separate verbs, as in Kubernetes RBAC. A restrictive rule
// (deny, require_approval) covering list that pins Namespaces and/or Names
// also matches the collection lists that would return the objects it names:
// the all-namespaces "list <res> -/-" (namespaced resources) and, for pinned
// Names, "list <res> <ns>/-" (#800; see k8sCollectionPatterns). Allow rules
// and other verbs are never widened.
type K8sRule struct {
	Verbs      []string `json:"verbs"`
	Resources  []string `json:"resources"`
	Namespaces []string `json:"namespaces,omitempty"`
	Names      []string `json:"names,omitempty"`
	Effect     string   `json:"effect"` // allow | deny | require_approval
}

// SABinding maps end-user groups to the ServiceAccount whose bound token is
// minted for them. Bindings are evaluated in order; the first whose Groups
// intersect the end user's groups wins. A binding with empty Groups is the
// default and matches any caller — including callers with no end-user
// identity (stdio/mTLS frontends).
type SABinding struct {
	Groups         []string `json:"groups,omitempty"`
	Namespace      string   `json:"namespace"`
	ServiceAccount string   `json:"service_account"`
}

// ClusterPolicy is the issuance policy for one Kubernetes cluster — the k8s
// analogue of HostPolicy, kept as a parallel type on purpose: the two targets
// share the control plane, not the descriptor.
type ClusterPolicy struct {
	// Connectivity — exposed to the broker via /v1/clusters.
	APIServer string `json:"api_server"` // https://host:port
	CACert    string `json:"ca_cert"`    // path to the cluster CA bundle (PEM)
	// RequirePQKex makes the broker (each action) and the signer (each token
	// mint) offer only the post-quantum hybrid key exchanges over TLS 1.3 when
	// they call this cluster's API server, failing the call instead of falling
	// back to a classical key exchange or TLS 1.2. Needs an API server built
	// with Go >= 1.24 (Kubernetes >= 1.33); a TLS proxy in front of it must
	// support the hybrids too. Off by default (#877).
	RequirePQKex bool `json:"require_pq_kex,omitempty"`

	// TokenFile is the signer's minter credential for this cluster: a
	// ServiceAccount token whose entire RBAC is `create` on
	// `serviceaccounts/token` for the bound SAs below. Never exposed.
	TokenFile string `json:"token_file"`

	// TokenTTLSeconds bounds the minted bound-token lifetime. 0 selects 600;
	// the valid range is [600, 900] (TokenRequest refuses less than 600).
	TokenTTLSeconds int `json:"token_ttl_seconds,omitempty"`

	// Groups / AllowedCallers: same RBAC semantics as HostPolicy.
	Groups         []string `json:"groups,omitempty"`
	AllowedCallers []string `json:"allowed_callers,omitempty"`

	// SABindings select the ServiceAccount (layer B: its native cluster RBAC)
	// per end-user group. At least one binding is required.
	SABindings []SABinding `json:"sa_bindings"`

	// Rules is the cluster's ActionPolicy. Unlike SSH hosts (default-allow
	// without a command_policy, for backward compatibility), a cluster is
	// DEFAULT-DENY: at least one allow/require_approval rule is required, and
	// anything unmatched is refused. There is no legacy to preserve here.
	Rules []K8sRule `json:"rules"`

	// ExtraResources extends the curated core resource table for this cluster
	// (explicit CRDs — no API discovery). Each entry's version must be a
	// Kubernetes API version (v1, v1beta1, v2alpha3), as it is part of the REST
	// path.
	ExtraResources []k8s.ResourceDef `json:"extra_resources,omitempty"`

	// Compiled state (CompileClusterPolicies); never serialised.
	Policies  PolicySet                  `json:"-"`
	Resources map[string]k8s.ResourceDef `json:"-"`
	CAPEM     []byte                     `json:"-"`
}

// ClusterTable maps cluster name → policy.
type ClusterTable map[string]ClusterPolicy

// AllowsCaller mirrors HostPolicy.AllowsCaller for clusters.
func (cp ClusterPolicy) AllowsCaller(cn string) bool {
	return callerAllowed(cp.AllowedCallers, cn)
}

// ClusterSetForCaller is HostSetForCaller for clusters: the set of clusters a
// caller may reach by group membership, and whether the caller is
// group-restricted at all (same default-deny / _default semantics — a non-empty
// callers table denies unlisted CNs).
func ClusterSetForCaller(callerCN string, clusters ClusterTable, callers CallerTable) (map[string]struct{}, bool) {
	if len(callers) == 0 {
		return nil, false
	}
	cp, ok := callers[callerCN]
	if !ok {
		// Unlisted CN inherits _default; an absent _default is the zero policy
		// (no groups) → empty set → default-deny.
		cp = callers[DefaultCallerKey]
	}
	allowed := make(map[string]struct{}, len(cp.AllowedGroups))
	for _, g := range cp.AllowedGroups {
		allowed[g] = struct{}{}
	}
	set := make(map[string]struct{})
	for name, c := range clusters {
		for _, g := range c.Groups {
			if _, ok := allowed[g]; ok {
				set[name] = struct{}{}
				break
			}
		}
	}
	return set, true
}

// TokenMinter mints a short-lived bound ServiceAccount token. Satisfied by
// *k8s.Minter; declared here so the signer core does not depend on the
// concrete client.
type TokenMinter interface {
	MintToken(ctx context.Context, cluster, namespace, serviceAccount string, ttl time.Duration) (k8s.MintedToken, error)
}

// CompileClusterPolicies validates every cluster and compiles its rules into
// the PolicySet machinery. hostNames is the SSH host table: cluster and host
// names must be disjoint because grants, waivers, and the audit Host field are
// indexed by that shared name. Reads each cluster's ca_cert so a missing or
// unparsable file fails the (re)load, not a request.
func CompileClusterPolicies(clusters ClusterTable, hosts PolicyTable) (ClusterTable, error) {
	out := make(ClusterTable, len(clusters))
	for name, cp := range clusters {
		if !reK8sClusterName.MatchString(name) {
			return nil, fmt.Errorf("cluster %q: invalid name (single [a-zA-Z0-9._-] token required)", name)
		}
		if _, dup := hosts[name]; dup {
			return nil, fmt.Errorf("cluster %q: name collides with an SSH host (grants and audit are indexed by this name)", name)
		}
		compiled, err := compileCluster(name, cp)
		if err != nil {
			return nil, err
		}
		out[name] = compiled
	}
	return out, nil
}

func compileCluster(name string, cp ClusterPolicy) (ClusterPolicy, error) {
	u, err := url.Parse(cp.APIServer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return cp, fmt.Errorf("cluster %q: api_server must be an https:// URL", name)
	}
	if cp.CACert == "" || cp.TokenFile == "" {
		return cp, fmt.Errorf("cluster %q: ca_cert and token_file are required", name)
	}
	raw, err := os.ReadFile(cp.CACert)
	if err != nil {
		return cp, fmt.Errorf("cluster %q: reading ca_cert: %w", name, err)
	}
	cp.CAPEM, err = parseCABundle(raw)
	if err != nil {
		return cp, fmt.Errorf("cluster %q: ca_cert %s: %w", name, cp.CACert, err)
	}
	if _, err := os.Stat(cp.TokenFile); err != nil {
		return cp, fmt.Errorf("cluster %q: token_file: %w", name, err)
	}
	if cp.TokenTTLSeconds == 0 {
		cp.TokenTTLSeconds = k8sTokenTTLDefault
	}
	if cp.TokenTTLSeconds < k8sTokenTTLMin || cp.TokenTTLSeconds > k8sTokenTTLMax {
		return cp, fmt.Errorf("cluster %q: token_ttl_seconds %d outside [%d, %d] (TokenRequest refuses less than %d)",
			name, cp.TokenTTLSeconds, k8sTokenTTLMin, k8sTokenTTLMax, k8sTokenTTLMin)
	}

	if len(cp.SABindings) == 0 {
		return cp, fmt.Errorf("cluster %q: at least one sa_binding is required", name)
	}
	for i, b := range cp.SABindings {
		if !reK8sNamespace.MatchString(b.Namespace) || !reK8sName.MatchString(b.ServiceAccount) {
			return cp, fmt.Errorf("cluster %q: sa_bindings[%d]: invalid namespace or service_account", name, i)
		}
	}

	cp.Resources, err = k8s.Resources(cp.ExtraResources)
	if err != nil {
		return cp, fmt.Errorf("cluster %q: %w", name, err)
	}

	policies, err := compileK8sRules(name, cp.Rules, cp.Resources)
	if err != nil {
		return cp, err
	}
	cp.Policies = policies
	return cp, nil
}

// parseCABundle validates a cluster ca_cert file at (re)load and returns the
// bytes the signer will publish on /v1/clusters: only re-encoded CERTIFICATE
// blocks, each of which must parse as an X.509 certificate. Anything else is
// refused rather than stripped — an empty or garbage file would otherwise be
// accepted here and fail every k8s request at the broker ("no CA certificate
// parsed"), and a combined PEM (a common kubeconfig-extraction mistake that
// leaves a PRIVATE KEY block next to the CA) would be served verbatim to every
// authorised caller and cached in every broker (#457).
func parseCABundle(raw []byte) ([]byte, error) {
	var out []byte
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("contains a %q PEM block; ca_cert must hold CERTIFICATE blocks only", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("CERTIFICATE block does not parse: %w", err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
	}
	if len(out) == 0 {
		return nil, errors.New("no CERTIFICATE PEM block found")
	}
	if !x509.NewCertPool().AppendCertsFromPEM(out) {
		return nil, errors.New("no CA certificate parsed")
	}
	return out, nil
}

// compileK8sRules materialises the structured rules as an allowlist
// CommandPolicy (allow + require_approval) plus, when any deny rule is present,
// a companion denylist CommandPolicy. Deny MUST land in a denylist-mode member:
// PolicySet.decideOne only consults a member's Deny slice when that member's
// Mode is denylist, so a deny pattern parked on the allowlist policy would be
// silently ignored and "deny wins" would not hold.
func compileK8sRules(cluster string, rules []K8sRule, table map[string]k8s.ResourceDef) (PolicySet, error) {
	allow := CommandPolicy{Mode: CmdPolicyAllowlist, Enforcement: CmdPolicyEnforce}
	deny := CommandPolicy{Mode: CmdPolicyDenylist, Enforcement: CmdPolicyEnforce}
	for i, r := range rules {
		re, collection, err := compileK8sRule(r, table)
		if err != nil {
			return nil, fmt.Errorf("cluster %q: rules[%d]: %w", cluster, i, err)
		}
		switch r.Effect {
		case K8sEffectAllow:
			allow.Allow = append(allow.Allow, re)
		case K8sEffectDeny:
			deny.Deny = append(deny.Deny, re)
			deny.Deny = append(deny.Deny, collection...)
		case K8sEffectRequireApproval:
			// require_approval implies allow: the action is permitted but gated.
			allow.Allow = append(allow.Allow, re)
			allow.RequireApproval = append(allow.RequireApproval, re)
			// The collection patterns only gate (#800): they are never added
			// to Allow, so they cannot permit a list no allow rule covers.
			allow.RequireApproval = append(allow.RequireApproval, collection...)
		default:
			return nil, fmt.Errorf("cluster %q: rules[%d]: unknown effect %q (allow, deny, or require_approval)", cluster, i, r.Effect)
		}
	}
	if len(allow.Allow) == 0 {
		return nil, fmt.Errorf("cluster %q: default-deny requires at least one allow or require_approval rule", cluster)
	}
	ps := PolicySet{allow}
	if len(deny.Deny) > 0 {
		ps = append(ps, deny)
	}
	if err := ps.Validate(); err != nil { // compiles the generated regexes
		return nil, fmt.Errorf("cluster %q: %w", cluster, err)
	}
	return ps, nil
}

// compileK8sRule turns one structured rule into an anchored regex over the
// canonical "<verb> <resource[.group]> <ns>/<name>" form. Every literal is
// QuoteMeta'd; only the "*" wildcard produces a character-class pattern, so
// the generated expression can never be widened by operator input.
//
// For a restrictive rule (deny, require_approval) it also returns the
// collection patterns of k8sCollectionPatterns (none when none apply); an
// allow rule never gets any, so an allow keeps its exact meaning.
func compileK8sRule(r K8sRule, table map[string]k8s.ResourceDef) (pattern string, collection []string, err error) {
	f, err := compileK8sFields(r, table)
	if err != nil {
		return "", nil, err
	}
	pattern = "^" + f.verbs + " " + f.resources + " " + f.namespaces + "/" + f.names + "$"
	if r.Effect == K8sEffectDeny || r.Effect == K8sEffectRequireApproval {
		collection = k8sCollectionPatterns(r, f, table)
	}
	return pattern, collection, nil
}

// k8sCollectionPatterns closes the collection-read gap of a restrictive rule
// (#800). A list action carries "-" as its name, and "-" as its namespace when
// it spans all namespaces, so a rule pinning namespaces never matches
// "list <res> -/-" and one pinning names never matches "list <res> <ns>/-" —
// yet those reads return exactly the objects the rule restricts. When the
// rule's verbs cover list (literally, or via "*"/omission) it returns, for the
// list verb ONLY:
//
//   - pinned names: "list <res> <rule's ns>/-" — the collection holding them,
//     which (with a wildcard namespaces field) includes "-/-";
//   - pinned namespaces: "list <namespaced res> -/-" — the all-namespaces
//     list. Cluster-scoped resources are left out: their canonical namespace
//     is always "-", so a namespace-pinned rule never matched them and none
//     of their objects lives in the pinned namespace.
//
// Every other verb keeps the rule's exact meaning, so get/apply/delete on a
// cluster-scoped object ("-" namespace) is not widened. Like the main pattern,
// each one is built only from QuoteMeta'd literals and the "*" wildcard
// classes of compileK8sFields.
func k8sCollectionPatterns(r K8sRule, f k8sRuleFields, table map[string]k8s.ResourceDef) []string {
	if !coversVerb(r.Verbs, K8sVerbList) {
		return nil
	}
	list := "^" + regexp.QuoteMeta(K8sVerbList) + " "
	var out []string
	if pinned(r.Names) {
		out = append(out, list+f.resources+" "+f.namespaces+"/-$")
	}
	if pinned(r.Namespaces) {
		if res := namespacedResources(r.Resources, table); res != "" {
			out = append(out, list+res+" -/-$")
		}
	}
	return out
}

// namespacedResources returns the regex alternation of the namespace-scoped
// resources a rule's resources field covers (every namespaced entry of the
// cluster's table, sorted, for "*"/omitted), or "" when it covers none.
func namespacedResources(resources []string, table map[string]k8s.ResourceDef) string {
	var toks []string
	if !pinned(resources) {
		for _, def := range table {
			if def.Namespaced {
				toks = append(toks, regexp.QuoteMeta(k8sResourceToken(def)))
			}
		}
		slices.Sort(toks)
	} else {
		for _, v := range resources {
			// Already validated by compileK8sFields.
			if def, err := k8s.Resolve(table, v, ""); err == nil && def.Namespaced {
				toks = append(toks, regexp.QuoteMeta(k8sResourceToken(def)))
			}
		}
	}
	if len(toks) == 0 {
		return ""
	}
	return "(?:" + strings.Join(toks, "|") + ")"
}

// k8sResourceToken is a resource's "<resource[.group]>" canonical token.
func k8sResourceToken(def k8s.ResourceDef) string {
	if def.Group != "" {
		return def.Resource + "." + def.Group
	}
	return def.Resource
}

// coversVerb reports whether a rule's verbs field matches verb: empty or "*"
// (any), or the literal verb.
func coversVerb(verbs []string, verb string) bool {
	return !pinned(verbs) || containsLiteral(verbs, verb)
}

// pinned reports whether a rule field restricts its values: non-empty and
// without the "*" wildcard (the inverse of compileAlternates' wildcard case).
func pinned(values []string) bool {
	return len(values) > 0 && !containsLiteral(values, "*")
}

// k8sRuleFields holds the compiled regex fragment of each rule field.
type k8sRuleFields struct {
	verbs, resources, namespaces, names string
}

// compileK8sFields validates a rule's fields and compiles each one to its
// regex fragment (see compileK8sRule).
func compileK8sFields(r K8sRule, table map[string]k8s.ResourceDef) (k8sRuleFields, error) {
	verbs, err := compileAlternates(r.Verbs, "verbs", `[a-z]+`, func(v string) (string, error) {
		for _, known := range K8sVerbs {
			if v == known {
				return regexp.QuoteMeta(v), nil
			}
		}
		return "", fmt.Errorf("unknown verb %q", v)
	})
	if err != nil {
		return k8sRuleFields{}, err
	}
	resources, err := compileAlternates(r.Resources, "resources", `[^ ]+`, func(v string) (string, error) {
		def, err := k8s.Resolve(table, v, "")
		if err != nil {
			return "", err
		}
		return regexp.QuoteMeta(k8sResourceToken(def)), nil
	})
	if err != nil {
		return k8sRuleFields{}, err
	}
	// logs reads pod logs only (K8sAction.Validate pins the resource), so a
	// rule naming the logs verb without a pods resource can never match an
	// action: refuse it at load rather than let the operator believe it grants
	// (or denies) something (#458).
	if containsLiteral(r.Verbs, K8sVerbLogs) && !resourcesCoverPods(r.Resources, table) {
		return k8sRuleFields{}, fmt.Errorf("verbs: logs reads pod logs only, but resources %v do not include pods (or *)", r.Resources)
	}
	namespaces, err := compileAlternates(r.Namespaces, "namespaces", `[^ /]+`, func(v string) (string, error) {
		if v != "-" && !reK8sNamespace.MatchString(v) {
			return "", fmt.Errorf("invalid namespace %q", v)
		}
		return regexp.QuoteMeta(v), nil
	})
	if err != nil {
		return k8sRuleFields{}, err
	}
	names, err := compileAlternates(r.Names, "names", `[^ ]+`, func(v string) (string, error) {
		if v != "-" && !reK8sName.MatchString(v) {
			return "", fmt.Errorf("invalid name %q", v)
		}
		return regexp.QuoteMeta(v), nil
	})
	if err != nil {
		return k8sRuleFields{}, err
	}
	return k8sRuleFields{verbs: verbs, resources: resources, namespaces: namespaces, names: names}, nil
}

// containsLiteral reports whether values names v literally. A "*" wildcard
// does not count: a wildcard verb list is not "about" any one verb.
func containsLiteral(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

// resourcesCoverPods reports whether a rule's resources field can match the
// core "pods" resource: empty or "*" (any), or an entry resolving to pods.
func resourcesCoverPods(resources []string, table map[string]k8s.ResourceDef) bool {
	if len(resources) == 0 {
		return true
	}
	for _, v := range resources {
		if v == "*" {
			return true
		}
		if def, err := k8s.Resolve(table, v, ""); err == nil && def.Resource == "pods" && def.Group == "" {
			return true
		}
	}
	return false
}

// compileAlternates builds the regex fragment for one rule field: an
// alternation of validated literals, or the wildcard pattern when the list is
// empty or contains "*".
func compileAlternates(values []string, field, wildcard string, lit func(string) (string, error)) (string, error) {
	if len(values) == 0 {
		return "(?:" + wildcard + ")", nil
	}
	alts := make([]string, 0, len(values))
	for _, v := range values {
		if v == "*" {
			return "(?:" + wildcard + ")", nil
		}
		l, err := lit(v)
		if err != nil {
			return "", fmt.Errorf("%s: %w", field, err)
		}
		alts = append(alts, l)
	}
	return "(?:" + strings.Join(alts, "|") + ")", nil
}

// bindingFor selects the ServiceAccount for the end user's groups: first
// group-intersecting binding wins; a binding with empty Groups is the default
// and matches anyone.
func (cp ClusterPolicy) bindingFor(endUserGroups []string) (SABinding, error) {
	for _, b := range cp.SABindings {
		if len(b.Groups) == 0 || GroupsIntersect(b.Groups, endUserGroups) {
			return b, nil
		}
	}
	return SABinding{}, ErrK8sNoBinding
}

// ErrK8sNoBinding means no sa_bindings entry matches the end user's groups, and
// ErrK8sNoMinter that the cluster has no token minter configured. Both are
// deployment/configuration conditions, not policy decisions on the action: the
// action may be perfectly allowed, but no bound token can ever be minted for
// this caller. signK8s checks them BEFORE the dry-run and approval returns so a
// dry run cannot say "allowed" and an approver cannot approve something the
// claim then fails (#670); on the live path they surface as 502 + outcome
// "error" (handleSignK8s), not "denied". Their text names no binding.
var (
	ErrK8sNoBinding = errors.New("no sa_binding matches the end user's groups")
	ErrK8sNoMinter  = errors.New("no token minter configured")
)

// resolveK8s authorises a Kubernetes intent against the cluster policy and
// the runtime grants, returning the decision. It mirrors PolicyTable.resolve's
// gate order (shape/SSH-knob validation → identity charsets → caller allowlist
// → per-user groups → resource normalization and anti-mismatch → action
// policy) and reuses resolveCommandPolicy via a synthetic HostPolicy so there
// is exactly one firewall evaluator for both targets. The authorisation gates
// run before the resource table is consulted so that an excluded caller
// learns nothing about the cluster's resources from the error text.
func (ct ClusterTable) resolveK8s(in Intent, grants GrantProvider) (Decision, commandPolicyResult, error) {
	cp, ok := ct[in.Host]
	if !ok {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("no policy for cluster: %q", in.Host)
	}
	if in.K8s == nil {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intent without an action")
	}
	if err := in.K8s.Validate(); err != nil {
		return Decision{}, commandPolicyResult{}, err
	}
	// The SSH-only intent knobs are meaningless for a stateless API call and
	// MUST NOT silently no-op: each one is a policy surface on hosts, so a
	// request that sets them is malformed or malicious.
	switch {
	case in.Sudo || in.SudoUser != "":
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intents do not support sudo")
	case in.PTY:
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intents do not support pty")
	case in.FileTransfer:
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intents do not support file transfer")
	case in.Purpose != PurposeOneshot || in.SessionMode != "":
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intents are one-shot only (no sessions)")
	case in.Role != RoleTarget:
		return Decision{}, commandPolicyResult{}, fmt.Errorf("k8s intents must have role %q", RoleTarget)
	}
	if HasUnsafeTokenChar(in.Caller) || HasUnsafeTokenChar(in.EndUser) || HasUnsafeTokenChar(in.EndUserContext) {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("caller, end_user or end_user_context contains disallowed characters (control or whitespace)")
	}
	// Caller allowlist and per-user groups come BEFORE the resource table is
	// consulted: the resolution and anti-mismatch errors below name this
	// cluster's resource table (extra_resources CRDs, API groups) and the
	// expected canonical, which an excluded caller must not be able to
	// enumerate from 403 texts (#600).
	if !callerAllowed(cp.AllowedCallers, in.Caller) {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("caller %q not authorised for %q", in.Caller, in.Host)
	}
	if in.EndUserGroups != nil && !GroupsIntersect(cp.Groups, in.EndUserGroups) {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("user %q not authorised for %q (groups)", in.EndUser, in.Host)
	}
	// Normalize the resource against this cluster's table: unknown resources
	// fail, a client-supplied group must agree with the table, and an omitted
	// group is filled in — the canonical form always carries the resolved
	// group, on both sides of the wire (the broker normalizes against the same
	// table before signing).
	def, err := k8s.Resolve(cp.Resources, in.K8s.Resource, in.K8s.Group)
	if err != nil {
		return Decision{}, commandPolicyResult{}, err
	}
	action := *in.K8s
	action.Group = def.Group
	// A cluster-scoped resource takes no namespace: drop any client-supplied one
	// so the canonical (the policy key, the signed audit, and the approval the
	// human sees) reflects the TRUE scope, matching execution — resourcePath
	// omits the namespace for these, so an unnormalized "kube-system/node-1"
	// would be audited/approved as namespace-scoped yet run cluster-wide. Mirrors
	// the group normalization above and keeps both sides' canonicals in agreement.
	if !def.Namespaced {
		action.Namespace = ""
	}
	// Anti-mismatch: the policy decides on, the audit records, and the approver
	// sees in.Command — it must be exactly the normalized canonical form of the
	// structured action, or a malicious broker could show the human one action
	// and run another.
	if canonical := action.Canonical(); in.Command != canonical {
		return Decision{}, commandPolicyResult{}, fmt.Errorf("command %q does not match the canonical action %q", in.Command, canonical)
	}

	// One evaluator for both targets: the cluster's compiled PolicySet rides
	// through the same resolveCommandPolicy as SSH hosts (grants widen, deny
	// wins, approve-and-learn waivers un-gate — all unchanged).
	res, err := resolveCommandPolicy(HostPolicy{Policies: cp.Policies}, in, grants)
	if err != nil {
		// A policy denial is decided on the normalized action too: hand it
		// back so the dry-run denial record names the canonical, not the raw
		// fields (#456). Pre-policy failures above return no action.
		return Decision{K8sAction: &action}, res, err
	}
	return Decision{
		RequireApproval:          res.RequireApproval,
		MatchedRule:              res.MatchedRule,
		CommandPolicyEnforcement: res.Enforcement,
		K8sAction:                &action,
	}, res, nil
}

// signK8s is the Kubernetes branch of Local.SignIntent: it authorises the
// action and, instead of building an SSH certificate, mints a short-lived
// bound ServiceAccount token for the SA selected by the end user's groups.
// The token plays the certificate's role in Issued; layer-B enforcement is
// the SA's native RBAC in the cluster.
//
// Unlike the SSH branch, a live (non-dry-run) denial returns BOTH a non-nil
// error and an *Issued carrying the projected Decision and the normalized
// K8sAction (nil on a pre-policy failure), so the caller can audit the denial
// against the action the policy actually decided on (#598). A mint failure
// returns (nil, *K8sMintError) as before; a missing minter or SA binding
// returns (nil, ErrK8sNoMinter/ErrK8sNoBinding) on the live path and a
// not-allowed Decision on a dry run (#670).
func (l *Local) signK8s(ctx context.Context, in Intent) (*Issued, error) {
	d, res, err := l.clusters.resolveK8s(in, l.grants)
	cp := l.clusters[in.Host]
	ttl := time.Duration(cp.TokenTTLSeconds) * time.Second
	if err != nil {
		// Policy denials return a populated commandPolicyResult (MatchedRule
		// etc.) plus an error whose text embeds the raw pattern. Project the
		// result so reason_code classifies like SSH (#119) and keep the regex
		// out of Reason (#379). Pre-policy errors (unknown cluster, validation)
		// have an empty MatchedRule and keep the error text.
		di := &DecisionInfo{
			Allowed:              false,
			MatchedRule:          res.MatchedRule,
			Enforcement:          res.Enforcement,
			Warning:              res.Warning,
			WouldDeny:            res.WouldDeny,
			WouldRequireApproval: res.WouldRequireApproval,
		}
		if res.MatchedRule != "" {
			di.Reason = "not allowed by cluster policy"
		} else {
			di.Reason = err.Error()
		}
		// d.K8sAction is the normalized action on a policy denial and nil on
		// a pre-policy failure (#456). In dry-run the denial is a result; on
		// the live path it is an error, but the projection rides along so the
		// caller's "denied" audit record names the canonical the policy
		// decided on (resolved group, namespace dropped for cluster-scoped
		// resources) rather than the raw request fields (#598).
		denied := &Issued{Decision: di, K8sAction: d.K8sAction}
		if in.DryRun {
			return denied, nil
		}
		return denied, err
	}
	// Minter and SA binding come BEFORE the dry-run and approval returns (#670):
	// they depend only on the cluster config and the end user's groups, so a
	// dry run must not report "allowed" for a request the live path can never
	// serve, and a human must not be asked to approve one that fails as soon
	// as it is claimed. Dry run reports the problem as a denial; the live path
	// returns a typed configuration error (ErrK8sNoMinter / ErrK8sNoBinding)
	// that handleSignK8s maps to 502 + outcome "error" — the same class as a
	// mint failure — instead of a policy "denied".
	var setupErr error
	var binding SABinding
	if l.minter == nil {
		setupErr = fmt.Errorf("cluster %q: %w", in.Host, ErrK8sNoMinter)
	} else if binding, err = cp.bindingFor(in.EndUserGroups); err != nil {
		setupErr = fmt.Errorf("cluster %q: %w", in.Host, err)
	}
	if setupErr != nil {
		if in.DryRun {
			di := decisionInfo(d, false)
			di.RequireApproval = false
			di.Reason = errors.Unwrap(setupErr).Error()
			return &Issued{Decision: di, K8sAction: d.K8sAction}, nil
		}
		return nil, setupErr
	}
	if in.DryRun {
		di := decisionInfo(d, true)
		di.TTLSeconds = int(ttl / time.Second)
		return &Issued{Decision: di, K8sAction: d.K8sAction}, nil
	}
	// Approval gate: identical to SSH — no credential without approval, and
	// Approved is only ever set via a trusted forwarder.
	if d.RequireApproval && !in.Approved {
		return &Issued{Decision: decisionInfo(d, true), K8sAction: d.K8sAction}, nil
	}
	minted, err := l.minter.MintToken(ctx, in.Host, binding.Namespace, binding.ServiceAccount, ttl)
	if err != nil {
		// Infrastructure failure, not a policy decision: the minter's message
		// names the SA binding and the TokenRequest path (sa_bindings is kept
		// off the wire everywhere else, #455), so it stays on the signer side.
		return nil, &K8sMintError{Cluster: in.Host, Detail: err}
	}
	di := decisionInfo(d, true)
	di.TTLSeconds = int(ttl / time.Second)
	return &Issued{
		K8sToken:       minted.Token,
		K8sTokenExpiry: minted.Expiry,
		K8sMintTLSKex:  minted.TLSKex,
		Serial:         newK8sSerial(),
		Decision:       di,
		K8sAction:      d.K8sAction,
	}, nil
}

// ErrK8sMintFailed marks a TokenRequest mint failure: an infrastructure error
// (minter credential expired, API server unreachable, RBAC drift), not a policy
// denial. Callers map it to an upstream/5xx outcome rather than "denied".
var ErrK8sMintFailed = errors.New("token minting failed")

// K8sMintError is the error signK8s returns when the bound-token mint fails.
// Error() is deliberately generic — it is what reaches the broker, the control
// plane and ultimately the model — while Detail keeps the minter's message
// (SA binding namespace/name, TokenRequest path, API status) for the signer's
// own log and signed audit record (#455). errors.Is(err, ErrK8sMintFailed)
// identifies it.
type K8sMintError struct {
	Cluster string
	Detail  error
}

func (e *K8sMintError) Error() string {
	return fmt.Sprintf("cluster %q: token minting failed", e.Cluster)
}

// Is reports ErrK8sMintFailed so callers can classify without the type.
func (e *K8sMintError) Is(target error) bool { return target == ErrK8sMintFailed }

// newK8sSerial mints a random audit serial for a k8s issuance, playing the
// role of the SSH certificate serial (correlates the signer's issuance entry
// with the broker's execution entry).
func newK8sSerial() uint64 {
	var b [8]byte
	// crypto/rand.Read cannot fail on Go 1.24+ (it crashes on RNG failure).
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
