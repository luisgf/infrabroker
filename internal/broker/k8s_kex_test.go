package broker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luisgf/infrabroker/internal/audit"
	"github.com/luisgf/infrabroker/internal/signer"
)

// kexK8sEngine builds an engine whose only cluster, prod-k8s, is an API server
// with the given TLS config (nil keeps Go's defaults, which negotiate the
// post-quantum hybrid) and require_pq_kex as requested. hits counts requests
// that got past the handshake.
func kexK8sEngine(t *testing.T, cfg *tls.Config, requirePQ bool) (*Engine, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"Pod","metadata":{"name":"web-1"}}`))
	}))
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	e := &Engine{
		cfg:      &Config{},
		sgn:      &fakeK8sSigner{allow: map[string]bool{"get pods prod/web-1": true}},
		auditLog: openTestAudit(t),
		clusters: map[string]signer.ClusterInfo{
			"prod-k8s": {APIServer: srv.URL, CACertPEM: caPEM, RequirePQKex: requirePQ},
		},
	}
	return e, &hits
}

// k8sAuditRecords parses the k8s records of the test's audit log.
func k8sAuditRecords(t *testing.T, e *Engine) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	for _, line := range readAuditLog(t, e) {
		var ent audit.Entry
		if err := json.Unmarshal([]byte(line), &ent); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, ent)
	}
	return out
}

func getWebPod(e *Engine) error {
	_, err := e.K8sExecute(context.Background(), Caller{ID: "alice"}, "prod-k8s",
		signer.K8sAction{Verb: "get", Resource: "pods", Namespace: "prod", Name: "web-1"}, nil, false, K8sExecuteOpts{})
	return err
}

// TestK8sExecuteAuditsNegotiatedTLSKex pins that the broker's executed record
// carries the TLS key exchange of the call to the API server, so an operator
// can find the clusters still on a classical one (#877).
func TestK8sExecuteAuditsNegotiatedTLSKex(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *tls.Config
		want string
	}{
		{"pq server", nil, "X25519MLKEM768"},
		{"classical server", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, "X25519"},
		{"TLS 1.2 server", &tls.Config{MaxVersion: tls.VersionTLS12}, "X25519 (TLS 1.2)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := kexK8sEngine(t, tc.cfg, false)
			if err := getWebPod(e); err != nil {
				t.Fatalf("K8sExecute without require_pq_kex must work: %v", err)
			}
			recs := k8sAuditRecords(t, e)
			if len(recs) != 1 || recs[0].Outcome != "executed" {
				t.Fatalf("want one executed record, got %+v", recs)
			}
			if recs[0].TLSKex != tc.want {
				t.Fatalf("tls_kex = %q, want %q", recs[0].TLSKex, tc.want)
			}
		})
	}
}

// TestK8sExecuteRequirePQKex pins the enforcement end to end through the
// broker: a cluster with require_pq_kex (as received from /v1/clusters) is
// reached over the hybrid when the server offers it, and refused at the
// handshake when it does not: nothing reaches the server, the model gets an
// error naming the setting, and the error record keeps the TLS detail (#877).
func TestK8sExecuteRequirePQKex(t *testing.T) {
	t.Run("pq server", func(t *testing.T) {
		e, _ := kexK8sEngine(t, nil, true)
		if err := getWebPod(e); err != nil {
			t.Fatalf("K8sExecute: %v", err)
		}
		if recs := k8sAuditRecords(t, e); len(recs) != 1 || recs[0].TLSKex != "X25519MLKEM768" {
			t.Fatalf("want one record with tls_kex X25519MLKEM768, got %+v", recs)
		}
	})
	t.Run("classical server", func(t *testing.T) {
		e, hits := kexK8sEngine(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, true)
		err := getWebPod(e)
		if err == nil || !strings.Contains(err.Error(), "require_pq_kex") {
			t.Fatalf("want an error naming require_pq_kex, got %v", err)
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("%d request(s) carrying the bound token reached a classical server", n)
		}
		recs := k8sAuditRecords(t, e)
		if len(recs) != 1 || recs[0].Outcome != "error" {
			t.Fatalf("want one error record, got %+v", recs)
		}
		if !strings.Contains(recs[0].Err, "require_pq_kex") || !strings.Contains(recs[0].Err, "remote error") {
			t.Errorf("error record must name the requirement and keep the TLS error: %q", recs[0].Err)
		}
		if recs[0].TLSKex != "" {
			t.Errorf("tls_kex = %q on a refused handshake, want empty", recs[0].TLSKex)
		}
	})
}
