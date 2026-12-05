package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/signer"
)

// TestHandleClustersExposesRequirePQKex pins that a cluster's require_pq_kex
// in signer.json reaches the broker through /v1/clusters: the broker enforces
// it on every action call, so a field dropped here would silently let it fall
// back to a classical key exchange (#877).
func TestHandleClustersExposesRequirePQKex(t *testing.T) {
	t.Parallel()
	local := signer.NewLocal(nil, nil, time.Minute).WithK8s(signer.ClusterTable{
		"pq":      {APIServer: "https://10.0.0.5:6443", RequirePQKex: true},
		"classic": {APIServer: "https://10.0.0.6:6443"},
	}, nil)
	srv := &server{local: local}
	req := hostsRequestAs("broker-1")
	req.URL.Path = "/v1/clusters"
	rec := httptest.NewRecorder()
	srv.handleClusters(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var got map[string]signer.WireClusterInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got["pq"].RequirePQKex {
		t.Errorf("require_pq_kex dropped from /v1/clusters: %s", rec.Body.String())
	}
	if got["classic"].RequirePQKex {
		t.Error("require_pq_kex must default to false")
	}
	// omitempty: a cluster without the requirement keeps the old wire shape.
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["classic"]["require_pq_kex"]; ok {
		t.Error("require_pq_kex must be omitted when false")
	}
}

// TestMinterTargetsCarryRequirePQKex pins that the signer's own TokenRequest
// calls honour the cluster's requirement too (#877).
func TestMinterTargetsCarryRequirePQKex(t *testing.T) {
	t.Parallel()
	targets := minterTargets(signer.ClusterTable{
		"pq":      {APIServer: "https://10.0.0.5:6443", RequirePQKex: true},
		"classic": {APIServer: "https://10.0.0.6:6443"},
	})
	if !targets["pq"].RequirePQKex {
		t.Error("require_pq_kex dropped from the minter target")
	}
	if targets["classic"].RequirePQKex {
		t.Error("require_pq_kex must default to false")
	}
}

// TestK8sIssuedRecordCarriesMintTLSKex pins that the signer's "issued" record
// names the key exchange of its TokenRequest call (tls_kex), and that the
// records of decisions that minted nothing do not (#877).
func TestK8sIssuedRecordCarriesMintTLSKex(t *testing.T) {
	t.Parallel()
	srv, auditPath := realK8sServer(t, []signer.K8sRule{
		{Verbs: []string{"get"}, Resources: []string{"pods"}, Effect: "allow"},
	})
	base := signer.WireRequest{TargetType: signer.TargetTypeK8s, Host: "prod-k8s",
		Role: signer.RoleTarget, Purpose: signer.PurposeOneshot,
		K8sVerb: "get", K8sResource: "pods", K8sNamespace: "prod", K8sName: "web-1",
		Command: "get pods prod/web-1"}

	dry := base
	dry.DryRun = true
	for _, req := range []signer.WireRequest{base, dry} {
		rec := httptest.NewRecorder()
		srv.handleSign(rec, signRequestAs(t, "broker-1", req))
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}
	entries := readAuditEntries(t, auditPath)
	if len(entries) != 2 {
		t.Fatalf("want 2 audit entries, got %d", len(entries))
	}
	if entries[0].Outcome != "issued" || entries[0].TLSKex != "X25519MLKEM768" {
		t.Errorf("issued record: outcome %q tls_kex %q, want issued / X25519MLKEM768", entries[0].Outcome, entries[0].TLSKex)
	}
	if entries[1].TLSKex != "" {
		t.Errorf("dry-run record tls_kex = %q, want empty (nothing was minted)", entries[1].TLSKex)
	}
}
