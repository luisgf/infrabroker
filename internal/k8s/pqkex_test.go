package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/auth"
)

// tlsAPI is a CA-pinned fake API server whose TLS config is cfg (nil keeps Go's
// defaults, which negotiate X25519MLKEM768 with a default Go client). hits
// counts the requests that reached the handler, i.e. got past the handshake.
type tlsAPI struct {
	srv   *httptest.Server
	caPEM []byte
	hits  atomic.Int32
	// hello is the last ClientHello the server saw.
	hello atomic.Pointer[tls.ClientHelloInfo]
}

func newTLSAPI(t *testing.T, cfg *tls.Config) *tlsAPI {
	t.Helper()
	a := &tlsAPI{}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":{"token":"tok","expirationTimestamp":"2030-01-01T00:00:00Z"}}`))
	}))
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		a.hello.Store(h)
		return nil, nil
	}
	a.srv.TLS = cfg
	// Refused handshakes are the point of several tests; keep them out of the output.
	a.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	a.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.srv.Certificate().Raw})
	return a
}

func (a *tlsAPI) target(requirePQ bool) Target {
	return Target{APIServer: a.srv.URL, CAPEM: a.caPEM, RequirePQKex: requirePQ}
}

// classicalTLS13 stands in for an API server (or a TLS proxy in front of it)
// that speaks TLS 1.3 but has no ML-KEM hybrid, e.g. one built with Go < 1.24.
func classicalTLS13() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}

// tls12Only stands in for an API server or load balancer stuck on TLS 1.2,
// which has no post-quantum key exchange at all.
func tls12Only() *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS12}
}

// TestClientRecordsNegotiatedTLSKex pins the audit half of #877 without
// require_pq_kex: every server is still reached (behaviour unchanged, TLS 1.2
// included), and the client reports what was negotiated, so an operator can
// see which clusters fell back to a classical key exchange.
func TestClientRecordsNegotiatedTLSKex(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cfg  func() *tls.Config
		want string
	}{
		{"pq server", func() *tls.Config { return nil }, "X25519MLKEM768"},
		{"classical TLS 1.3 server", classicalTLS13, "X25519"},
		{"TLS 1.2 server", tls12Only, "X25519 (TLS 1.2)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newTLSAPI(t, tc.cfg())
			c, err := NewClient(a.target(false), "tok", 5*time.Second)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if got := c.TLSKex(); got != "" {
				t.Fatalf("TLSKex before any call = %q, want empty", got)
			}
			if _, err := c.Get(context.Background(), mustDef(t, "pods"), "ns", "p"); err != nil {
				t.Fatalf("Get without require_pq_kex must still reach the server: %v", err)
			}
			if got := c.TLSKex(); got != tc.want {
				t.Fatalf("TLSKex = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRequirePQKexOffersOnlyHybridsOverTLS13 pins what a require_pq_kex
// client puts in its ClientHello: TLS 1.3 only, and only the ML-KEM hybrids
// (all three, so a FIPS build still has one), the same list as the internal
// TLS clients.
func TestRequirePQKexOffersOnlyHybridsOverTLS13(t *testing.T) {
	t.Parallel()
	a := newTLSAPI(t, nil)
	c, err := NewClient(a.target(true), "tok", 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.Get(context.Background(), mustDef(t, "pods"), "ns", "p"); err != nil {
		t.Fatalf("Get against a PQ server: %v", err)
	}
	if got := c.TLSKex(); got != "X25519MLKEM768" {
		t.Fatalf("TLSKex = %q, want X25519MLKEM768", got)
	}
	h := a.hello.Load()
	if h == nil {
		t.Fatal("server saw no ClientHello")
	}
	if !slices.Equal(h.SupportedCurves, auth.PQKeyExchanges()) {
		t.Errorf("offered groups = %v, want only %v", h.SupportedCurves, auth.PQKeyExchanges())
	}
	if !slices.Equal(h.SupportedVersions, []uint16{tls.VersionTLS13}) {
		t.Errorf("offered versions = %v, want only TLS 1.3", h.SupportedVersions)
	}
}

// TestRequirePQKexRefusesClassicalServers pins the fail-closed half: against a
// server without a hybrid, or on TLS 1.2, a require_pq_kex call fails at the
// handshake (nothing reaches the server, so the bearer token is never sent
// over a classical channel), with an error that names the setting and carries
// no address, while AuditDetail keeps the TLS error for the operator.
func TestRequirePQKexRefusesClassicalServers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cfg  func() *tls.Config
	}{
		{"classical TLS 1.3 server", classicalTLS13},
		{"TLS 1.2 server", tls12Only},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newTLSAPI(t, tc.cfg())
			c, err := NewClient(a.target(true), "tok", 5*time.Second)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			_, err = c.Get(context.Background(), mustDef(t, "pods"), "ns", "p")
			if err == nil {
				t.Fatal("Get succeeded over a classical key exchange on a cluster that requires a post-quantum one")
			}
			var pe *PQKexError
			if !errors.As(err, &pe) {
				t.Fatalf("want a *PQKexError, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), "require_pq_kex") || !strings.Contains(err.Error(), "X25519MLKEM768") {
				t.Errorf("error does not explain the requirement: %v", err)
			}
			if host := a.srv.Listener.Addr().String(); strings.Contains(err.Error(), host) {
				t.Errorf("model-facing error leaks the API server address %s: %v", host, err)
			}
			if d := AuditDetail(err); !strings.Contains(d, "require_pq_kex") || len(d) <= len(err.Error()) {
				t.Errorf("AuditDetail must add the TLS error: %q", d)
			}
			if n := a.hits.Load(); n != 0 {
				t.Errorf("%d request(s) reached the server", n)
			}
			if got := c.TLSKex(); got != "" {
				t.Errorf("TLSKex = %q after a refused handshake, want empty", got)
			}
		})
	}
}

// otherCAPEM returns a self-signed CA that did not sign the httptest servers'
// certificate (they all share one built-in certificate).
func otherCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestRequirePQKexDoesNotMislabelCertificateErrors pins that a certificate the
// pinned CA does not sign is reported as before, not blamed on require_pq_kex.
func TestRequirePQKexDoesNotMislabelCertificateErrors(t *testing.T) {
	t.Parallel()
	a := newTLSAPI(t, nil)
	c, err := NewClient(Target{APIServer: a.srv.URL, CAPEM: otherCAPEM(t), RequirePQKex: true}, "tok", 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = c.Get(context.Background(), mustDef(t, "pods"), "ns", "p")
	if err == nil {
		t.Fatal("a certificate from another CA must fail")
	}
	var pe *PQKexError
	if errors.As(err, &pe) || strings.Contains(err.Error(), "require_pq_kex") {
		t.Fatalf("a certificate failure must not be reported as the PQ requirement: %v", err)
	}
}

// TestMinterRequirePQKex pins the signer's half: the TokenRequest call honours
// the cluster's requirement too, and its error keeps the TLS detail (it stays
// on the signer side, #455).
func TestMinterRequirePQKex(t *testing.T) {
	t.Parallel()
	a := newTLSAPI(t, classicalTLS13())
	tokFile := filepath.Join(t.TempDir(), "minter.token")
	if err := os.WriteFile(tokFile, []byte("minter"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewMinter(map[string]MinterTarget{
		"classic": {Target: a.target(false), TokenFile: tokFile},
		"pq":      {Target: a.target(true), TokenFile: tokFile},
	})
	minted, err := m.MintToken(context.Background(), "classic", "a", "b", 10*time.Minute)
	if err != nil {
		t.Fatalf("MintToken without the requirement: %v", err)
	}
	if minted.TLSKex != "X25519" {
		t.Errorf("TLSKex = %q, want X25519", minted.TLSKex)
	}
	before := a.hits.Load()
	if _, err := m.MintToken(context.Background(), "pq", "a", "b", 10*time.Minute); err == nil ||
		!strings.Contains(err.Error(), "require_pq_kex") || !strings.Contains(err.Error(), "remote error") {
		t.Fatalf("want a mint error naming require_pq_kex with the TLS detail, got %v", err)
	}
	if a.hits.Load() != before {
		t.Error("the minter credential reached a server without a post-quantum key exchange")
	}
}

// TestRequirePQKexFailsClosedUnderTLSMLKEMOff pins the GODEBUG=tlsmlkem=0
// case: the hybrids are disabled, so a require_pq_kex client has nothing to
// offer and refuses up front, naming both settings, like
// auth.ClientTLSConfig. A cluster without the requirement is unaffected.
// Not parallel: it sets the process environment.
func TestRequirePQKexFailsClosedUnderTLSMLKEMOff(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	a := newTLSAPI(t, nil)
	_, err := NewClient(a.target(true), "tok", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "tlsmlkem=0") || !strings.Contains(err.Error(), "require_pq_kex") {
		t.Fatalf("want an error naming tlsmlkem=0 and require_pq_kex, got %v", err)
	}
	if _, err := NewClient(a.target(false), "tok", 5*time.Second); err != nil {
		t.Fatalf("a cluster without require_pq_kex must not be affected: %v", err)
	}
}

// TestTLSKexFormat pins the tls_kex rendering of the cases a handshake cannot
// easily produce in a test.
func TestTLSKexFormat(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cs   *tls.ConnectionState
		want string
	}{
		{nil, ""},
		{&tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP256r1MLKEM768}, "SecP256r1MLKEM768"},
		{&tls.ConnectionState{Version: tls.VersionTLS12}, "unknown (TLS 1.2)"},
	} {
		if got := tlsKex(tc.cs); got != tc.want {
			t.Errorf("tlsKex(%+v) = %q, want %q", tc.cs, got, tc.want)
		}
	}
}
