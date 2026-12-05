package signer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/k8s"
)

// testCACertPEM returns a real self-signed CA certificate (PEM) and the PEM of
// its private key, so the fixture exercises the load-time parse (#457).
func testCACertPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-k8s-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// writeTestFile writes content to a fresh temp file and returns its path.
func writeTestFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// testClusterFiles creates a throwaway CA PEM and minter token file.
func testClusterFiles(t *testing.T) (caPath, tokPath string) {
	t.Helper()
	certPEM, _ := testCACertPEM(t)
	caPath = writeTestFile(t, "ca.crt", certPEM)
	tokPath = writeTestFile(t, "minter.token", []byte("minter"))
	return caPath, tokPath
}

func testCluster(t *testing.T, rules []K8sRule) ClusterPolicy {
	t.Helper()
	ca, tok := testClusterFiles(t)
	return ClusterPolicy{
		APIServer: "https://10.0.0.5:6443",
		CACert:    ca,
		TokenFile: tok,
		Groups:    []string{"platform"},
		SABindings: []SABinding{
			{Groups: []string{"platform"}, Namespace: "agents", ServiceAccount: "broker-platform"},
			{Namespace: "agents", ServiceAccount: "broker-default"}, // default binding
		},
		Rules: rules,
	}
}

func compileOne(t *testing.T, cp ClusterPolicy) ClusterTable {
	t.Helper()
	ct, err := CompileClusterPolicies(ClusterTable{"prod-k8s": cp}, nil)
	if err != nil {
		t.Fatalf("CompileClusterPolicies: %v", err)
	}
	return ct
}

// fakeMinter records the last mint and returns a fixed token.
type fakeMinter struct {
	cluster, ns, sa string
	ttl             time.Duration
	fail            bool
}

func (m *fakeMinter) MintToken(_ context.Context, cluster, ns, sa string, ttl time.Duration) (k8s.MintedToken, error) {
	m.cluster, m.ns, m.sa, m.ttl = cluster, ns, sa, ttl
	if m.fail {
		return k8s.MintedToken{}, context.DeadlineExceeded
	}
	return k8s.MintedToken{Token: "tok-" + sa, Expiry: time.Now().Add(ttl)}, nil
}

func k8sIntent(action K8sAction) Intent {
	return Intent{
		TargetType: TargetTypeK8s,
		Host:       "prod-k8s",
		Role:       RoleTarget,
		Purpose:    PurposeOneshot,
		Caller:     "broker-1",
		K8s:        &action,
		Command:    action.Canonical(),
	}
}

func TestCompileClusterPoliciesValidation(t *testing.T) {
	t.Parallel()
	base := func(t *testing.T) ClusterPolicy {
		return testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}})
	}
	// ca_cert variants: the file is parsed at (re)load (#457), so an empty or
	// garbage file, a CERTIFICATE block that is not a certificate, and a
	// combined cert+private-key file (kubeconfig-extraction mistake) must all
	// fail the load instead of every request — or, worse, being served verbatim
	// on /v1/clusters.
	certPEM, keyPEM := testCACertPEM(t)
	emptyCA := writeTestFile(t, "empty.crt", nil)
	garbageCA := writeTestFile(t, "garbage.crt", []byte("not a pem file\n"))
	badBlockCA := writeTestFile(t, "badblock.crt", []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"))
	certAndKeyCA := writeTestFile(t, "cert-and-key.crt", append(append([]byte{}, certPEM...), keyPEM...))
	keyOnlyCA := writeTestFile(t, "key-only.crt", keyPEM)
	cases := []struct {
		name   string
		mutate func(*ClusterPolicy)
		hosts  PolicyTable
		want   string
	}{
		{"http api server", func(c *ClusterPolicy) { c.APIServer = "http://x:6443" }, nil, "https"},
		{"missing ca_cert", func(c *ClusterPolicy) { c.CACert = "/nonexistent" }, nil, "ca_cert"},
		{"empty ca_cert", func(c *ClusterPolicy) { c.CACert = emptyCA }, nil, "no CERTIFICATE PEM block"},
		{"garbage ca_cert", func(c *ClusterPolicy) { c.CACert = garbageCA }, nil, "no CERTIFICATE PEM block"},
		{"ca_cert block is not a certificate", func(c *ClusterPolicy) { c.CACert = badBlockCA }, nil, "does not parse"},
		{"ca_cert with private key", func(c *ClusterPolicy) { c.CACert = certAndKeyCA }, nil, `"EC PRIVATE KEY" PEM block`},
		{"ca_cert is a private key", func(c *ClusterPolicy) { c.CACert = keyOnlyCA }, nil, `"EC PRIVATE KEY" PEM block`},
		{"missing token file", func(c *ClusterPolicy) { c.TokenFile = "/nonexistent" }, nil, "token_file"},
		{"ttl below min", func(c *ClusterPolicy) { c.TokenTTLSeconds = 300 }, nil, "token_ttl_seconds"},
		{"ttl above max", func(c *ClusterPolicy) { c.TokenTTLSeconds = 3600 }, nil, "token_ttl_seconds"},
		{"no bindings", func(c *ClusterPolicy) { c.SABindings = nil }, nil, "sa_binding"},
		{"no rules", func(c *ClusterPolicy) { c.Rules = nil }, nil, "allow"},
		{"deny-only rules", func(c *ClusterPolicy) {
			c.Rules = []K8sRule{{Verbs: []string{"*"}, Resources: []string{"secrets"}, Effect: "deny"}}
		}, nil, "at least one allow"},
		{"unknown effect", func(c *ClusterPolicy) { c.Rules[0].Effect = "audit" }, nil, "effect"},
		{"unknown verb", func(c *ClusterPolicy) { c.Rules[0].Verbs = []string{"exec"} }, nil, "verb"},
		{"unknown resource", func(c *ClusterPolicy) { c.Rules[0].Resources = []string{"widgets"} }, nil, "unknown k8s resource"},
		// logs reads pod logs only: a rule naming logs without pods can never
		// match an action, so it is refused at load (#458).
		{"logs on non-pod resources", func(c *ClusterPolicy) {
			c.Rules = append(c.Rules, K8sRule{Verbs: []string{"logs"}, Resources: []string{"deployments", "configmaps"}, Effect: "allow"})
		}, nil, "pod logs only"},
		{"logs deny on non-pod resources", func(c *ClusterPolicy) {
			c.Rules = append(c.Rules, K8sRule{Verbs: []string{"get", "logs"}, Resources: []string{"services"}, Effect: "deny"})
		}, nil, "pod logs only"},
		{"host name collision", nil, PolicyTable{"prod-k8s": HostPolicy{}}, "collides"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := base(t)
			if tc.mutate != nil {
				tc.mutate(&cp)
			}
			_, err := CompileClusterPolicies(ClusterTable{"prod-k8s": cp}, tc.hosts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// TestCompileClusterCAPEMIsCertificatesOnly pins the #457 shape of what the
// signer publishes on /v1/clusters: the parsed, re-encoded CERTIFICATE blocks
// of ca_cert — never the raw file (bundle comments such as the `subject=`
// lines openssl emits are dropped; both certificates of a two-cert bundle are
// kept) — and the result must satisfy the broker's fail-closed pool build.
func TestCompileClusterCAPEMIsCertificatesOnly(t *testing.T) {
	t.Parallel()
	cert1, _ := testCACertPEM(t)
	cert2, _ := testCACertPEM(t)
	bundle := []byte("subject=CN = test-k8s-ca\nissuer=CN = test-k8s-ca\n")
	bundle = append(bundle, cert1...)
	bundle = append(bundle, []byte("# second root\n")...)
	bundle = append(bundle, cert2...)
	cp := testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}})
	cp.CACert = writeTestFile(t, "bundle.crt", bundle)
	ct := compileOne(t, cp)
	got := ct["prod-k8s"].CAPEM
	want := append(append([]byte{}, cert1...), cert2...)
	if !bytes.Equal(got, want) {
		t.Errorf("CAPEM must be exactly the re-encoded CERTIFICATE blocks:\n got %q\nwant %q", got, want)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(got) {
		t.Error("published CAPEM must build a cert pool (the broker pins it fail-closed)")
	}
}

func TestResolveK8sDecisions(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get", "list", "logs"}, Resources: []string{"pods", "deployments"}, Effect: "allow"},
		{Verbs: []string{"apply"}, Resources: []string{"deployments"}, Namespaces: []string{"staging"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"pods"}, Namespaces: []string{"prod"}, Effect: "require_approval"},
		{Verbs: []string{"*"}, Resources: []string{"secrets"}, Effect: "deny"},
	}))

	cases := []struct {
		name     string
		action   K8sAction
		allowed  bool
		approval bool
	}{
		{"read allowed anywhere", K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"}, true, false},
		{"logs on pods allowed", K8sAction{Verb: "logs", Resource: "pods", Namespace: "prod", Name: "web-1"}, true, false},
		// The read rule names deployments too, but logs reads pod logs only:
		// the grammar refuses it before the rule is consulted (#458).
		{"logs on non-pod rejected", K8sAction{Verb: "logs", Resource: "deployments", Group: "apps", Namespace: "prod", Name: "api"}, false, false},
		{"list cluster-wide", K8sAction{Verb: "list", Resource: "deployments", Group: "apps"}, true, false},
		{"apply scoped to staging", K8sAction{Verb: "apply", Resource: "deployments", Group: "apps", Namespace: "staging", Name: "api"}, true, false},
		{"apply outside scope denied", K8sAction{Verb: "apply", Resource: "deployments", Group: "apps", Namespace: "prod", Name: "api"}, false, false},
		{"delete gated by approval", K8sAction{Verb: "delete", Resource: "pods", Namespace: "prod", Name: "web-1"}, true, true},
		{"delete outside scope denied", K8sAction{Verb: "delete", Resource: "pods", Namespace: "staging", Name: "web-1"}, false, false},
		{"default-deny unmatched", K8sAction{Verb: "delete", Resource: "deployments", Namespace: "prod", Name: "api"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, err := ct.resolveK8s(k8sIntent(tc.action), nil)
			if tc.allowed && err != nil {
				t.Fatalf("must be allowed: %v", err)
			}
			if !tc.allowed && err == nil {
				t.Fatal("must be denied")
			}
			if tc.allowed && d.RequireApproval != tc.approval {
				t.Errorf("RequireApproval = %v, want %v", d.RequireApproval, tc.approval)
			}
		})
	}

	// Deny must win over an OVERLAPPING allow — not merely be masked by
	// default-deny. Here "get secrets" is EXPLICITLY allowed by the read rule,
	// yet the secrets deny rule must still block it. Without a dedicated
	// denylist member (deny parked on the allowlist policy) the allow would win.
	overlap := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get", "list"}, Resources: []string{"pods", "secrets"}, Effect: "allow"},
		{Verbs: []string{"*"}, Resources: []string{"secrets"}, Effect: "deny"},
	}))
	if _, _, err := overlap.resolveK8s(k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"}), nil); err != nil {
		t.Fatalf("get pods must be allowed by the read rule: %v", err)
	}
	if _, _, err := overlap.resolveK8s(k8sIntent(K8sAction{Verb: "get", Resource: "secrets", Namespace: "prod", Name: "db"}), nil); err == nil {
		t.Error("deny must win over the overlapping allow for secrets")
	}
}

func TestResolveK8sClusterScopedNamespaceNormalized(t *testing.T) {
	t.Parallel()
	// A rule on a cluster-scoped resource (nodes): its canonical namespace is
	// always "-". The signer must strip any client-supplied namespace before it
	// decides/audits/approves, so the approver sees the true cluster-wide scope
	// and a namespaced deny cannot be dodged by presenting a bogus namespace.
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"delete"}, Resources: []string{"nodes"}, Effect: "allow"},
	}))

	// The true cluster-scoped form (no namespace) is authorised.
	if _, _, err := ct.resolveK8s(k8sIntent(K8sAction{Verb: "delete", Resource: "nodes", Name: "node-1"}), nil); err != nil {
		t.Fatalf("cluster-scoped delete must be allowed: %v", err)
	}

	// A struct namespace on a cluster-scoped resource is normalized away before
	// the canonical is recomputed, so it agrees with the normalized command a
	// fixed broker sends. Without the normalization this mismatches and errors.
	in := k8sIntent(K8sAction{Verb: "delete", Resource: "nodes", Name: "node-1"}) // Command = "delete nodes -/node-1"
	in.K8s = &K8sAction{Verb: "delete", Resource: "nodes", Namespace: "kube-system", Name: "node-1"}
	if _, _, err := ct.resolveK8s(in, nil); err != nil {
		t.Fatalf("signer must normalize the cluster-scoped namespace to '-': %v", err)
	}

	// A broker that presents a namespaced cluster-scoped command — trying to make
	// the audit/approval show a narrower scope than what runs, or to dodge a
	// namespaced deny — is rejected by the anti-mismatch guard (the recomputed
	// canonical is namespace-stripped and no longer matches).
	bad := k8sIntent(K8sAction{Verb: "delete", Resource: "nodes", Namespace: "kube-system", Name: "node-1"})
	if _, _, err := ct.resolveK8s(bad, nil); err == nil {
		t.Fatal("a namespaced cluster-scoped command must be rejected (namespace is not part of its canonical)")
	}
}

// TestResolveK8sRestrictiveRuleCoversCollectionList locks in #800: a deny or
// require_approval rule that pins namespaces and/or names must also restrict
// the collection reads ("list <res> -/-", "list <res> <ns>/-") that return the
// objects it restricts, or a broad allow beside it leaks them via k8s_list.
// Only restrictive rules covering the list verb are extended; allow rules and
// every non-list verb keep their exact meaning.
func TestResolveK8sRestrictiveRuleCoversCollectionList(t *testing.T) {
	t.Parallel()
	type row struct {
		name     string
		action   K8sAction
		allowed  bool
		approval bool
	}
	cases := []struct {
		name  string
		rules []K8sRule
		rows  []row
	}{
		{
			name: "issue repro",
			rules: []K8sRule{
				{Verbs: []string{"get", "list"}, Resources: []string{"configmaps", "secrets", "pods"}, Effect: "allow"},
				{Verbs: []string{"*"}, Resources: []string{"configmaps", "secrets"}, Namespaces: []string{"kube-system"}, Effect: "deny"},
				{Verbs: []string{"*"}, Resources: []string{"secrets"}, Names: []string{"db-creds"}, Effect: "deny"},
				{Verbs: []string{"list", "get"}, Resources: []string{"pods"}, Namespaces: []string{"prod"}, Effect: "require_approval"},
			},
			rows: []row{
				{"get pinned ns denied", K8sAction{Verb: "get", Resource: "secrets", Namespace: "kube-system", Name: "x"}, false, false},
				{"list pinned ns denied", K8sAction{Verb: "list", Resource: "secrets", Namespace: "kube-system"}, false, false},
				{"list all namespaces denied (bypass)", K8sAction{Verb: "list", Resource: "secrets"}, false, false},
				{"get pinned name denied", K8sAction{Verb: "get", Resource: "secrets", Namespace: "prod", Name: "db-creds"}, false, false},
				{"list namespace holding pinned name denied (bypass)", K8sAction{Verb: "list", Resource: "secrets", Namespace: "prod"}, false, false},
				{"list pinned ns gated", K8sAction{Verb: "list", Resource: "pods", Namespace: "prod"}, true, true},
				{"list all namespaces gated (bypass)", K8sAction{Verb: "list", Resource: "pods"}, true, true},
				{"get pinned ns gated", K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"}, true, true},
				{"list other ns not gated", K8sAction{Verb: "list", Resource: "pods", Namespace: "staging"}, true, false},
				{"get other secret allowed", K8sAction{Verb: "get", Resource: "secrets", Namespace: "prod", Name: "other"}, true, false},
				{"list other configmaps ns allowed", K8sAction{Verb: "list", Resource: "configmaps", Namespace: "default"}, true, false},
			},
		},
		{
			name: "combined pins",
			rules: []K8sRule{
				{Verbs: []string{"get", "list"}, Resources: []string{"secrets"}, Effect: "allow"},
				{Verbs: []string{"list"}, Resources: []string{"secrets"}, Namespaces: []string{"kube-system"}, Names: []string{"x"}, Effect: "deny"},
			},
			rows: []row{
				{"list pinned ns denied", K8sAction{Verb: "list", Resource: "secrets", Namespace: "kube-system"}, false, false},
				{"list all namespaces denied", K8sAction{Verb: "list", Resource: "secrets"}, false, false},
				{"list other ns allowed", K8sAction{Verb: "list", Resource: "secrets", Namespace: "prod"}, true, false},
				// The deny covers list only: get stays a separate verb.
				{"get pinned object allowed", K8sAction{Verb: "get", Resource: "secrets", Namespace: "kube-system", Name: "x"}, true, false},
			},
		},
		{
			name: "allow rules are never widened",
			rules: []K8sRule{
				{Verbs: []string{"list"}, Resources: []string{"pods"}, Namespaces: []string{"prod"}, Effect: "allow"},
				{Verbs: []string{"get", "list"}, Resources: []string{"configmaps"}, Names: []string{"app-config"}, Effect: "allow"},
			},
			rows: []row{
				{"list pinned ns allowed", K8sAction{Verb: "list", Resource: "pods", Namespace: "prod"}, true, false},
				{"list all namespaces still denied", K8sAction{Verb: "list", Resource: "pods"}, false, false},
				{"get pinned name allowed", K8sAction{Verb: "get", Resource: "configmaps", Namespace: "prod", Name: "app-config"}, true, false},
				{"list namespace still denied", K8sAction{Verb: "list", Resource: "configmaps", Namespace: "prod"}, false, false},
				{"list all namespaces of name still denied", K8sAction{Verb: "list", Resource: "configmaps"}, false, false},
			},
		},
		{
			// require_approval implies allow for what it names, but its
			// collection extension only gates: it must never permit a list
			// that no allow rule covers.
			name: "require_approval extension does not grant",
			rules: []K8sRule{
				{Verbs: []string{"list"}, Resources: []string{"pods"}, Namespaces: []string{"prod"}, Effect: "require_approval"},
			},
			rows: []row{
				{"list pinned ns gated", K8sAction{Verb: "list", Resource: "pods", Namespace: "prod"}, true, true},
				{"list all namespaces still denied", K8sAction{Verb: "list", Resource: "pods"}, false, false},
			},
		},
		{
			name: "restrictive rule without list is unchanged",
			rules: []K8sRule{
				{Verbs: []string{"get", "list"}, Resources: []string{"secrets"}, Effect: "allow"},
				{Verbs: []string{"get"}, Resources: []string{"secrets"}, Namespaces: []string{"kube-system"}, Effect: "deny"},
				{Verbs: []string{"get", "delete"}, Resources: []string{"secrets"}, Names: []string{"db-creds"}, Effect: "require_approval"},
			},
			rows: []row{
				{"get pinned ns denied", K8sAction{Verb: "get", Resource: "secrets", Namespace: "kube-system", Name: "x"}, false, false},
				{"list pinned ns allowed", K8sAction{Verb: "list", Resource: "secrets", Namespace: "kube-system"}, true, false},
				{"list all namespaces allowed", K8sAction{Verb: "list", Resource: "secrets"}, true, false},
				{"get pinned name gated", K8sAction{Verb: "get", Resource: "secrets", Namespace: "prod", Name: "db-creds"}, true, true},
				{"list namespace not gated", K8sAction{Verb: "list", Resource: "secrets", Namespace: "prod"}, true, false},
			},
		},
		{
			name: "non-list verbs are not widened",
			rules: []K8sRule{
				{Effect: "allow"}, // everything
				{Resources: []string{"*"}, Namespaces: []string{"kube-system"}, Effect: "deny"}, // omitted verbs = any
				{Verbs: []string{"*"}, Resources: []string{"secrets"}, Names: []string{"db-creds"}, Effect: "deny"},
			},
			rows: []row{
				{"get cluster-scoped allowed", K8sAction{Verb: "get", Resource: "nodes", Name: "x"}, true, false},
				{"delete cluster-scoped allowed", K8sAction{Verb: "delete", Resource: "namespaces", Name: "y"}, true, false},
				{"get other secret allowed", K8sAction{Verb: "get", Resource: "secrets", Namespace: "prod", Name: "other"}, true, false},
				{"delete other secret allowed", K8sAction{Verb: "delete", Resource: "secrets", Namespace: "prod", Name: "other"}, true, false},
				{"get pinned ns denied", K8sAction{Verb: "get", Resource: "pods", Namespace: "kube-system", Name: "x"}, false, false},
				{"list all namespaces denied (wildcard verbs)", K8sAction{Verb: "list", Resource: "pods"}, false, false},
				{"list other ns allowed", K8sAction{Verb: "list", Resource: "pods", Namespace: "prod"}, true, false},
				{"list secrets namespace denied", K8sAction{Verb: "list", Resource: "secrets", Namespace: "prod"}, false, false},
				// Cluster-scoped objects never live in kube-system: the
				// namespace-pinned deny must not start blocking their list.
				{"list nodes allowed", K8sAction{Verb: "list", Resource: "nodes"}, true, false},
				{"list namespaces allowed", K8sAction{Verb: "list", Resource: "namespaces"}, true, false},
			},
		},
		{
			name: "cluster-scoped resources",
			rules: []K8sRule{
				{Verbs: []string{"get", "list"}, Effect: "allow"},
				{Verbs: []string{"list"}, Resources: []string{"nodes", "pods"}, Namespaces: []string{"prod"}, Effect: "require_approval"},
				{Verbs: []string{"*"}, Resources: []string{"namespaces"}, Names: []string{"kube-system"}, Effect: "deny"},
			},
			rows: []row{
				{"list nodes not gated by ns pin", K8sAction{Verb: "list", Resource: "nodes"}, true, false},
				{"list pods all namespaces gated", K8sAction{Verb: "list", Resource: "pods"}, true, true},
				// A name pin applies to cluster-scoped resources too: the
				// list would return the pinned object.
				{"list namespaces denied by name pin", K8sAction{Verb: "list", Resource: "namespaces"}, false, false},
				{"get other namespace allowed", K8sAction{Verb: "get", Resource: "namespaces", Name: "default"}, true, false},
				{"get pinned namespace denied", K8sAction{Verb: "get", Resource: "namespaces", Name: "kube-system"}, false, false},
			},
		},
		{
			name: "explicit dash pin keeps working",
			rules: []K8sRule{
				{Verbs: []string{"list"}, Resources: []string{"pods"}, Namespaces: []string{"-"}, Effect: "allow"},
				{Verbs: []string{"get", "list"}, Resources: []string{"secrets"}, Effect: "allow"},
				{Verbs: []string{"list"}, Resources: []string{"secrets"}, Namespaces: []string{"-"}, Effect: "deny"},
			},
			rows: []row{
				{"allow dash pin: all namespaces allowed", K8sAction{Verb: "list", Resource: "pods"}, true, false},
				{"allow dash pin: single ns denied", K8sAction{Verb: "list", Resource: "pods", Namespace: "prod"}, false, false},
				{"deny dash pin: all namespaces denied", K8sAction{Verb: "list", Resource: "secrets"}, false, false},
				{"deny dash pin: single ns allowed", K8sAction{Verb: "list", Resource: "secrets", Namespace: "prod"}, true, false},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct := compileOne(t, testCluster(t, tc.rules))
			for _, r := range tc.rows {
				d, _, err := ct.resolveK8s(k8sIntent(r.action), nil)
				if r.allowed && err != nil {
					t.Errorf("%s (%s): must be allowed: %v", r.name, r.action.Canonical(), err)
					continue
				}
				if !r.allowed && err == nil {
					t.Errorf("%s (%s): must be denied (matched %q)", r.name, r.action.Canonical(), d.MatchedRule)
					continue
				}
				if r.allowed && d.RequireApproval != r.approval {
					t.Errorf("%s (%s): RequireApproval = %v, want %v", r.name, r.action.Canonical(), d.RequireApproval, r.approval)
				}
			}
		})
	}
}

func TestResolveK8sRejectsSSHKnobsAndMismatch(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}}))
	base := K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "x"}

	mutations := []struct {
		name string
		mut  func(*Intent)
	}{
		{"sudo", func(in *Intent) { in.Sudo = true }},
		{"pty", func(in *Intent) { in.PTY = true }},
		{"file transfer", func(in *Intent) { in.FileTransfer = true }},
		{"session", func(in *Intent) { in.Purpose = PurposeSession; in.SessionMode = SessionModeExec }},
		{"bastion role", func(in *Intent) { in.Role = RoleBastion }},
		{"command mismatch", func(in *Intent) { in.Command = "get pods prod/other" }},
		{"non-normalized group", func(in *Intent) {
			// The broker must canonicalize with the RESOLVED group; a bare
			// "deployments" command string is a mismatch.
			in.K8s = &K8sAction{Verb: "get", Resource: "deployments", Namespace: "p", Name: "x"}
			in.Command = "get deployments p/x"
		}},
		{"no action", func(in *Intent) { in.K8s = nil }},
		{"unsafe end user", func(in *Intent) { in.EndUser = "alice evil=1" }},
		{"unsafe end user context", func(in *Intent) { in.EndUserContext = "abc elev=sudo:root" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			in := k8sIntent(base)
			tc.mut(&in)
			if _, _, err := ct.resolveK8s(in, nil); err == nil {
				t.Error("must be rejected")
			}
		})
	}
}

func TestResolveK8sRBAC(t *testing.T) {
	t.Parallel()
	cp := testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}})
	cp.AllowedCallers = []string{"broker-1"}
	ct := compileOne(t, cp)
	action := K8sAction{Verb: "get", Resource: "pods", Namespace: "p", Name: "x"}

	// Caller allowlist.
	in := k8sIntent(action)
	in.Caller = "rogue"
	if _, _, err := ct.resolveK8s(in, nil); err == nil {
		t.Error("allowed_callers must gate the cluster")
	}
	// Per-user groups: nil = no filter; non-intersecting = denied.
	in = k8sIntent(action)
	in.EndUserGroups = []string{"web"}
	if _, _, err := ct.resolveK8s(in, nil); err == nil {
		t.Error("end-user groups must gate the cluster")
	}
	in.EndUserGroups = []string{"platform"}
	if _, _, err := ct.resolveK8s(in, nil); err != nil {
		t.Errorf("intersecting groups must pass: %v", err)
	}
}

// TestResolveK8sAuthGatesPrecedeResourceTable pins #600: the caller allowlist
// and the per-user group gate run BEFORE the resource is resolved against the
// cluster's table and before the anti-mismatch check, so an excluded caller
// (or a user outside the cluster's groups) cannot enumerate extra_resources
// CRDs, API groups or the expected canonical from the 403 text — every probe
// gets the same "not authorised" error.
func TestResolveK8sAuthGatesPrecedeResourceTable(t *testing.T) {
	t.Parallel()
	cp := testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods", "certificates"}, Effect: "allow"}})
	cp.AllowedCallers = []string{"broker-1"}
	cp.ExtraResources = []k8s.ResourceDef{{Resource: "certificates", Group: "cert-manager.io", Version: "v1", Kind: "Certificate", Namespaced: true}}
	ct := compileOne(t, cp)

	probes := []struct {
		name string
		in   Intent
	}{
		{"wrong group", func() Intent {
			in := k8sIntent(K8sAction{Verb: "get", Resource: "certificates", Group: "cert-manager.io", Namespace: "p", Name: "x"})
			in.K8s.Group = "wrong.io"
			return in
		}()},
		{"unknown resource", k8sIntent(K8sAction{Verb: "get", Resource: "nonexistent", Namespace: "p", Name: "x"})},
		{"command mismatch", func() Intent {
			in := k8sIntent(K8sAction{Verb: "get", Resource: "certificates", Namespace: "p", Name: "x"})
			in.Command = "get certificates p/x" // the canonical carries the resolved group
			return in
		}()},
	}
	leaks := []string{"cert-manager.io", "wrong.io", "extra_resources", "core table", "canonical", "nonexistent"}
	for _, excl := range []struct {
		name string
		mut  func(*Intent)
		want string
	}{
		{"excluded caller", func(in *Intent) { in.Caller = "rogue" }, `caller "rogue" not authorised`},
		{"user outside groups", func(in *Intent) { in.EndUser = "bob"; in.EndUserGroups = []string{"web"} }, `user "bob" not authorised`},
	} {
		for _, p := range probes {
			t.Run(excl.name+"/"+p.name, func(t *testing.T) {
				in := p.in
				excl.mut(&in)
				_, _, err := ct.resolveK8s(in, nil)
				if err == nil {
					t.Fatal("must be rejected")
				}
				if !strings.Contains(err.Error(), excl.want) {
					t.Errorf("error = %q, want the authorisation error containing %q", err, excl.want)
				}
				for _, leak := range leaks {
					if strings.Contains(err.Error(), leak) {
						t.Errorf("error %q leaks resource-table detail %q to an unauthorised caller", err, leak)
					}
				}
			})
		}
	}
	// The same probes from an authorised caller still get the specific
	// resolution error (the gate order changed, not the resolution).
	for _, p := range probes {
		if _, _, err := ct.resolveK8s(p.in, nil); err == nil || strings.Contains(err.Error(), "not authorised") {
			t.Errorf("%s: authorised caller must get the resolution error, got %v", p.name, err)
		}
	}
}

func TestResolveK8sGrantsAndWaivers(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"pods"}, Effect: "require_approval"},
	}))
	grants := NewGrantStore()
	now := time.Now()

	// A widen-only grant admits an action the baseline denies (clusters are
	// always allowlist-active, so grants apply with no special case).
	restart := K8sAction{Verb: "apply", Resource: "deployments", Group: "apps", Namespace: "prod", Name: "api"}
	if _, _, err := ct.resolveK8s(k8sIntent(restart), grants); err == nil {
		t.Fatal("baseline must deny apply")
	}
	if _, err := grants.Add(Grant{Host: "prod-k8s", Allow: []string{`^apply deployments\.apps prod/api$`},
		GrantedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ct.resolveK8s(k8sIntent(restart), grants); err != nil {
		t.Errorf("grant must widen the cluster allowlist: %v", err)
	}

	// An approve-and-learn waiver un-gates require_approval for the exact
	// canonical action.
	del := K8sAction{Verb: "delete", Resource: "pods", Namespace: "prod", Name: "web-1"}
	d, _, err := ct.resolveK8s(k8sIntent(del), grants)
	if err != nil || !d.RequireApproval {
		t.Fatalf("delete must be approval-gated: %+v, %v", d, err)
	}
	if _, err := grants.Add(Grant{Host: "prod-k8s",
		WaiveApproval: []string{"^" + regexpQuote(del.Canonical()) + "$"},
		Caller:        "broker-1",
		GrantedAt:     now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	d, _, err = ct.resolveK8s(k8sIntent(del), grants)
	if err != nil || d.RequireApproval {
		t.Errorf("waiver must un-gate the approved action: %+v, %v", d, err)
	}
}

func regexpQuote(s string) string {
	return strings.NewReplacer(`.`, `\.`, `/`, `/`).Replace(s)
}

func TestSignK8sMintsBoundToken(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"pods"}, Effect: "require_approval"},
	}))
	minter := &fakeMinter{}
	l := NewLocal(nil, nil, time.Minute).WithK8s(ct, minter)

	// Allowed read for a platform user → token minted for the platform SA.
	in := k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"})
	in.EndUser, in.EndUserGroups = "alice", []string{"platform"}
	issued, err := l.SignIntent(context.Background(), in)
	if err != nil {
		t.Fatalf("SignIntent: %v", err)
	}
	if issued.K8sToken != "tok-broker-platform" || issued.Certificate != nil {
		t.Errorf("expected a bound token for the platform binding: %+v", issued)
	}
	if issued.Serial == 0 || issued.K8sTokenExpiry.IsZero() {
		t.Errorf("audit serial and expiry must be set: %+v", issued)
	}
	if minter.cluster != "prod-k8s" || minter.ns != "agents" || minter.ttl != 600*time.Second {
		t.Errorf("mint parameters: %+v", minter)
	}

	// No end-user identity → the default binding.
	in = k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"})
	issued, err = l.SignIntent(context.Background(), in)
	if err != nil || issued.K8sToken != "tok-broker-default" {
		t.Errorf("default binding must serve identity-less callers: %+v, %v", issued, err)
	}

	// Approval gate: no token before approval; token after (forwarder sets it).
	del := k8sIntent(K8sAction{Verb: "delete", Resource: "pods", Namespace: "prod", Name: "web-1"})
	issued, err = l.SignIntent(context.Background(), del)
	if err != nil {
		t.Fatal(err)
	}
	if issued.K8sToken != "" || issued.Decision == nil || !issued.Decision.RequireApproval {
		t.Errorf("approval-gated action must return decision without a token: %+v", issued)
	}
	del.Approved = true
	issued, err = l.SignIntent(context.Background(), del)
	if err != nil || issued.K8sToken == "" {
		t.Errorf("approved action must mint: %+v, %v", issued, err)
	}

	// Dry run returns the decision and never mints.
	minter.cluster = ""
	dry := k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"})
	dry.DryRun = true
	issued, err = l.SignIntent(context.Background(), dry)
	if err != nil || issued.K8sToken != "" || issued.Decision == nil || !issued.Decision.Allowed {
		t.Errorf("dry-run: %+v, %v", issued, err)
	}
	if minter.cluster != "" {
		t.Error("dry-run must not mint a token")
	}
	// Dry-run denial is a result, not an error (same contract as SSH).
	dry.K8s = &K8sAction{Verb: "apply", Resource: "configmaps", Namespace: "p", Name: "x"}
	dry.Command = dry.K8s.Canonical()
	issued, err = l.SignIntent(context.Background(), dry)
	if err != nil || issued.Decision == nil || issued.Decision.Allowed {
		t.Errorf("dry-run denial: %+v, %v", issued, err)
	}
}

// TestSignK8sDryRunProjectsMatchedRule pins #379: a k8s dry-run denial must
// carry MatchedRule (so reason_code classifies like SSH) and must not put the
// raw policy pattern in Reason.
func TestSignK8sDryRunProjectsMatchedRule(t *testing.T) {
	t.Parallel()
	cp := testCluster(t, []K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"pods"}, Effect: "deny"},
	})
	l := NewLocal(nil, nil, time.Minute).WithK8s(compileOne(t, cp), &fakeMinter{})

	// Default-deny / allowlist miss.
	miss := k8sIntent(K8sAction{Verb: "apply", Resource: "configmaps", Namespace: "p", Name: "x"})
	miss.DryRun = true
	issued, err := l.SignIntent(context.Background(), miss)
	if err != nil || issued.Decision == nil || issued.Decision.Allowed {
		t.Fatalf("allowlist miss: %+v, %v", issued, err)
	}
	if issued.Decision.MatchedRule != "allowlist:no-match" {
		t.Errorf("allowlist miss MatchedRule = %q, want allowlist:no-match", issued.Decision.MatchedRule)
	}
	if issued.Decision.Reason != "not allowed by cluster policy" {
		t.Errorf("allowlist miss Reason = %q, want generic (must not embed the rule)", issued.Decision.Reason)
	}

	// Explicit deny: MatchedRule carries the generated regex; Reason must not.
	deny := k8sIntent(K8sAction{Verb: "delete", Resource: "pods", Namespace: "prod", Name: "web-1"})
	deny.DryRun = true
	issued, err = l.SignIntent(context.Background(), deny)
	if err != nil || issued.Decision == nil || issued.Decision.Allowed {
		t.Fatalf("deny: %+v, %v", issued, err)
	}
	if !strings.HasPrefix(issued.Decision.MatchedRule, "deny:") {
		t.Errorf("deny MatchedRule = %q, want deny:…", issued.Decision.MatchedRule)
	}
	if strings.Contains(issued.Decision.Reason, issued.Decision.MatchedRule) || strings.Contains(issued.Decision.Reason, "deny:") {
		t.Errorf("deny Reason leaked the rule: %q (MatchedRule=%q)", issued.Decision.Reason, issued.Decision.MatchedRule)
	}
}

func TestSignK8sBindingSelection(t *testing.T) {
	t.Parallel()
	cp := testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}})
	cp.SABindings = []SABinding{{Groups: []string{"platform"}, Namespace: "agents", ServiceAccount: "sa-platform"}}
	l := NewLocal(nil, nil, time.Minute).WithK8s(compileOne(t, cp), &fakeMinter{})

	// The cluster group gate passes (nil groups = unrestricted), but no binding
	// matches an identity-less caller when there is no default binding.
	in := k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "p", Name: "x"})
	if _, err := l.SignIntent(context.Background(), in); err == nil || !strings.Contains(err.Error(), "sa_binding") {
		t.Errorf("no matching binding must fail closed: %v", err)
	}

	// #670: the binding is selected BEFORE the dry-run return, so the preview
	// agrees with the live path: not allowed, with the reason.
	dry := in
	dry.DryRun = true
	iss, err := l.SignIntent(context.Background(), dry)
	if err != nil {
		t.Fatalf("dry run reports the missing binding as a decision, not an error: %v", err)
	}
	if iss.Decision == nil || iss.Decision.Allowed || !strings.Contains(iss.Decision.Reason, "no sa_binding matches the end user's groups") {
		t.Errorf("dry run with no matching binding must be Allowed=false with the reason, got %+v", iss.Decision)
	}
	if iss.K8sAction == nil {
		t.Error("the dry-run denial still names the normalized action")
	}

	// #670: the live failure is a configuration/infra error (ErrK8sNoBinding),
	// never a policy denial and never a K8sMintError (nothing was minted).
	_, err = l.SignIntent(context.Background(), in)
	var me *K8sMintError
	if !errors.Is(err, ErrK8sNoBinding) || errors.As(err, &me) {
		t.Errorf("live path must return ErrK8sNoBinding, got %v", err)
	}

	// A matching group selects the binding: dry run is allowed again.
	ok := dry
	ok.EndUserGroups = []string{"platform"}
	if iss, err := l.SignIntent(context.Background(), ok); err != nil || iss.Decision == nil || !iss.Decision.Allowed {
		t.Errorf("a matching binding must keep the dry run allowed: %+v, %v", iss, err)
	}
}

// TestSignK8sApprovalGateChecksBindingAndMinterFirst pins #670: an
// approval-gated action must not return the approval-required result (and so
// must not ask a human to approve) when the live claim can never mint — no
// matching sa_binding, or no minter. Once a binding and a minter exist the
// approval gate works as before.
func TestSignK8sApprovalGateChecksBindingAndMinterFirst(t *testing.T) {
	t.Parallel()
	rules := []K8sRule{{Verbs: []string{"delete"}, Resources: []string{"pods"}, Namespaces: []string{"prod"}, Effect: "require_approval"}}
	del := func() Intent {
		return k8sIntent(K8sAction{Verb: "delete", Resource: "pods", Namespace: "prod", Name: "web-1"})
	}

	cp := testCluster(t, rules)
	cp.SABindings = []SABinding{{Groups: []string{"platform"}, Namespace: "agents", ServiceAccount: "sa-platform"}}
	ct := compileOne(t, cp)

	// No matching binding: the approval-gated live request fails closed with the
	// typed error instead of an approval-required Issued.
	l := NewLocal(nil, nil, time.Minute).WithK8s(ct, &fakeMinter{})
	iss, err := l.SignIntent(context.Background(), del())
	if !errors.Is(err, ErrK8sNoBinding) || iss != nil {
		t.Fatalf("approval-gated + no binding: want ErrK8sNoBinding and no Issued, got %+v, %v", iss, err)
	}

	// No minter: same, with ErrK8sNoMinter; the dry run says not allowed.
	noMinter := NewLocal(nil, nil, time.Minute).WithK8s(ct, nil)
	in := del()
	in.EndUserGroups = []string{"platform"}
	if _, err := noMinter.SignIntent(context.Background(), in); !errors.Is(err, ErrK8sNoMinter) {
		t.Errorf("live path with no minter must return ErrK8sNoMinter, got %v", err)
	}
	in.DryRun = true
	iss, err = noMinter.SignIntent(context.Background(), in)
	if err != nil || iss.Decision == nil || iss.Decision.Allowed || iss.Decision.RequireApproval ||
		!strings.Contains(iss.Decision.Reason, "no token minter configured") {
		t.Errorf("dry run with no minter must be Allowed=false: %+v, %v", iss, err)
	}

	// With a binding and a minter the approval gate is unchanged.
	in = del()
	in.EndUserGroups = []string{"platform"}
	iss, err = l.SignIntent(context.Background(), in)
	if err != nil || iss.K8sToken != "" || iss.Decision == nil || !iss.Decision.RequireApproval {
		t.Errorf("approval gate must still return approval-required: %+v, %v", iss, err)
	}
	in.Approved = true
	if iss, err := l.SignIntent(context.Background(), in); err != nil || iss.K8sToken == "" {
		t.Errorf("approved claim must mint: %+v, %v", iss, err)
	}
}

func TestHostAllowlistActiveCoversClusters(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}}))
	l := NewLocal(nil, PolicyTable{}, time.Minute).WithK8s(ct, &fakeMinter{})

	exists, allowlist := l.HostAllowlistActive("prod-k8s")
	if !exists || !allowlist {
		t.Errorf("clusters must be grant-eligible (allowlist-active): exists=%v allowlist=%v", exists, allowlist)
	}
}

// leakyMinter fails the way a real TokenRequest does: the message names the SA
// binding and the API path (#455).
type leakyMinter struct{}

func (leakyMinter) MintToken(_ context.Context, cluster, ns, sa string, _ time.Duration) (k8s.MintedToken, error) {
	return k8s.MintedToken{}, fmt.Errorf("minting token for %s/%s on %q: k8s: POST /api/v1/namespaces/%s/serviceaccounts/%s/token: 401 Unauthorized", ns, sa, cluster, ns, sa)
}

// TestSignK8sMintFailureIsGenericUpstreamError locks in #455: a mint failure is
// an infrastructure error (ErrK8sMintFailed), its wire-facing message is
// generic (no SA binding, no TokenRequest path, no API status), and the detail
// stays available to the signer for its own log and audit record.
func TestSignK8sMintFailureIsGenericUpstreamError(t *testing.T) {
	t.Parallel()
	cp := testCluster(t, []K8sRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"}})
	l := NewLocal(nil, nil, time.Minute).WithK8s(compileOne(t, cp), leakyMinter{})
	_, err := l.SignIntent(context.Background(), k8sIntent(K8sAction{Verb: "get", Resource: "pods", Namespace: "p", Name: "x"}))
	if err == nil {
		t.Fatal("a mint failure must fail the sign")
	}
	if !errors.Is(err, ErrK8sMintFailed) {
		t.Fatalf("err must be ErrK8sMintFailed, got %v", err)
	}
	for _, leak := range []string{"serviceaccounts", "/token", "401", "namespaces/"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("wire-facing error leaks %q: %q", leak, err.Error())
		}
	}
	var me *K8sMintError
	if !errors.As(err, &me) || me.Cluster != "prod-k8s" || !strings.Contains(me.Detail.Error(), "serviceaccounts") {
		t.Fatalf("K8sMintError must keep the cluster and the minter detail, got %#v", me)
	}
}

// TestSignK8sReturnsNormalizedAction pins #456: every Issued that passed
// normalization carries the action the policy actually decided on — group
// filled in from the resource table, namespace dropped for cluster-scoped
// resources — so the signer's audit record can name the canonical instead of
// the caller's raw fields. Pre-policy failures carry none.
// TestSignK8sLiveDenialReturnsNormalizedAction pins #598: a live (non-dry-run)
// policy denial returns the error AND an Issued carrying the projected
// decision and the NORMALIZED action — resolved group, namespace dropped for
// a cluster-scoped resource — so the handler's "denied" record names the same
// canonical as the dry-run denial record. A pre-policy failure (unknown
// resource) carries no action; a mint failure still returns (nil, err).
func TestSignK8sLiveDenialReturnsNormalizedAction(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"nodes"}, Namespaces: []string{"never"}, Effect: "deny"},
	}))
	l := NewLocal(nil, nil, time.Minute).WithK8s(ct, &fakeMinter{})

	// Default-deny on a grouped resource with the group omitted: the action
	// the policy decided on carries "apps".
	deploy := K8sAction{Verb: "delete", Resource: "deployments", Namespace: "prod", Name: "api"}
	in := Intent{TargetType: TargetTypeK8s, Host: "prod-k8s", Role: RoleTarget, Purpose: PurposeOneshot,
		Caller: "broker-1", K8s: &deploy, Command: "delete deployments.apps prod/api"}
	issued, err := l.SignIntent(context.Background(), in)
	if err == nil {
		t.Fatal("live denial must still be an error")
	}
	if issued == nil || issued.K8sToken != "" || issued.K8sAction == nil {
		t.Fatalf("live denial must hand back the normalized action: %+v", issued)
	}
	if got := issued.K8sAction.Canonical(); got != "delete deployments.apps prod/api" {
		t.Errorf("K8sAction = %q, want the resolved-group canonical", got)
	}
	if issued.Decision == nil || issued.Decision.Allowed || issued.Decision.MatchedRule != "allowlist:no-match" {
		t.Errorf("Decision = %+v, want the projected allowlist miss", issued.Decision)
	}

	// Cluster-scoped resource with a client-supplied namespace: decided (and
	// to be audited) as "-", not kube-system.
	nodes := K8sAction{Verb: "delete", Resource: "nodes", Namespace: "kube-system", Name: "victim"}
	in = Intent{TargetType: TargetTypeK8s, Host: "prod-k8s", Role: RoleTarget, Purpose: PurposeOneshot,
		Caller: "broker-1", K8s: &nodes, Command: "delete nodes -/victim"}
	issued, err = l.SignIntent(context.Background(), in)
	if err == nil || issued == nil || issued.K8sAction == nil {
		t.Fatalf("cluster-scoped live denial must hand back the normalized action: %+v, %v", issued, err)
	}
	if issued.K8sAction.Namespace != "" || issued.K8sAction.Canonical() != "delete nodes -/victim" {
		t.Errorf("K8sAction = %+v, want the namespace dropped", issued.K8sAction)
	}
	if strings.Contains(issued.Decision.Reason, "deny:") {
		t.Errorf("Reason leaked the rule: %q", issued.Decision.Reason)
	}

	// Pre-policy failure: no action (the handler falls back to the raw fields).
	bogus := K8sAction{Verb: "get", Resource: "nonexistent", Namespace: "p", Name: "x"}
	in = Intent{TargetType: TargetTypeK8s, Host: "prod-k8s", Role: RoleTarget, Purpose: PurposeOneshot,
		Caller: "broker-1", K8s: &bogus, Command: "get nonexistent p/x"}
	issued, err = l.SignIntent(context.Background(), in)
	if err == nil {
		t.Fatal("unknown resource must be rejected")
	}
	if issued != nil && issued.K8sAction != nil {
		t.Errorf("pre-policy failure must carry no normalized action: %+v", issued.K8sAction)
	}
}

func TestSignK8sReturnsNormalizedAction(t *testing.T) {
	t.Parallel()
	ct := compileOne(t, testCluster(t, []K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"deployments"}, Effect: "allow"},
		{Verbs: []string{"delete"}, Resources: []string{"nodes"}, Effect: "require_approval"},
	}))
	l := NewLocal(nil, nil, time.Minute).WithK8s(ct, &fakeMinter{})

	// Issued: deployments with an empty group → group "apps" filled in.
	raw := K8sAction{Verb: "get", Resource: "deployments", Namespace: "prod", Name: "api"}
	in := Intent{TargetType: TargetTypeK8s, Host: "prod-k8s", Role: RoleTarget, Purpose: PurposeOneshot,
		Caller: "broker-1", K8s: &raw, Command: "get deployments.apps prod/api"}
	issued, err := l.SignIntent(context.Background(), in)
	if err != nil {
		t.Fatalf("SignIntent: %v", err)
	}
	if issued.K8sToken == "" || issued.K8sAction == nil || issued.K8sAction.Canonical() != "get deployments.apps prod/api" {
		t.Fatalf("issued must carry the normalized action: %+v", issued)
	}
	if raw.Group != "" {
		t.Errorf("the caller's action must not be mutated: %+v", raw)
	}

	// Approval-required: a cluster-scoped resource with a client-supplied
	// namespace → namespace dropped.
	nodes := K8sAction{Verb: "delete", Resource: "nodes", Namespace: "kube-system", Name: "victim"}
	in = Intent{TargetType: TargetTypeK8s, Host: "prod-k8s", Role: RoleTarget, Purpose: PurposeOneshot,
		Caller: "broker-1", K8s: &nodes, Command: "delete nodes -/victim"}
	issued, err = l.SignIntent(context.Background(), in)
	if err != nil {
		t.Fatalf("SignIntent (approval): %v", err)
	}
	if issued.K8sToken != "" || issued.Decision == nil || !issued.Decision.RequireApproval {
		t.Fatalf("expected an approval-gated decision: %+v", issued)
	}
	if issued.K8sAction == nil || issued.K8sAction.Namespace != "" || issued.K8sAction.Canonical() != "delete nodes -/victim" {
		t.Errorf("approval-required must carry the normalized action: %+v", issued.K8sAction)
	}

	// Dry-run, policy denial: still normalized (the policy decided on it).
	in.DryRun = true
	in.K8s = &K8sAction{Verb: "get", Resource: "nodes", Namespace: "kube-system", Name: "victim"}
	in.Command = "get nodes -/victim"
	issued, err = l.SignIntent(context.Background(), in)
	if err != nil {
		t.Fatalf("SignIntent (dry-run denied): %v", err)
	}
	if issued.Decision == nil || issued.Decision.Allowed {
		t.Fatalf("expected a dry-run denial: %+v", issued)
	}
	if issued.K8sAction == nil || issued.K8sAction.Canonical() != "get nodes -/victim" {
		t.Errorf("dry-run policy denial must carry the normalized action: %+v", issued.K8sAction)
	}

	// Dry-run, pre-policy failure (unknown resource): no normalized action.
	in.K8s = &K8sAction{Verb: "get", Resource: "widgets", Namespace: "prod", Name: "x"}
	in.Command = "get widgets prod/x"
	issued, err = l.SignIntent(context.Background(), in)
	if err != nil {
		t.Fatalf("SignIntent (dry-run pre-policy): %v", err)
	}
	if issued.K8sAction != nil {
		t.Errorf("a pre-policy failure must not carry a normalized action: %+v", issued.K8sAction)
	}
}
