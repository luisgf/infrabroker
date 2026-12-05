package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/auth"
	"github.com/luisgf/infrabroker/internal/signer"
)

// pqPKI writes a CA plus a server and a client certificate and returns the
// server files and the client's tls.Config pieces.
func pqPKI(t *testing.T) (certFile, keyFile, caFile string, client tls.Certificate, pool *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool = x509.NewCertPool()
	pool.AddCert(caCert)
	caFile = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf := func(name string, serial int64, eku x509.ExtKeyUsage) (string, string, tls.Certificate) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			DNSNames:  []string{"localhost"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		kb, _ := x509.MarshalPKCS8PrivateKey(priv)
		cf, kf := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, c
	}
	certFile, keyFile, _ = leaf("server", 2, x509.ExtKeyUsageServerAuth)
	_, _, client = leaf("client", 3, x509.ExtKeyUsageClientAuth)
	return
}

// handshakeOK runs a real TLS handshake over a pipe and reports whether it
// completed.
func handshakeOK(srv, cli *tls.Config) bool {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)
	done := make(chan error, 1)
	go func() {
		err := tls.Server(c1, srv).Handshake()
		if err != nil {
			c1.Close()
		}
		done <- err
	}()
	cerr := tls.Client(c2, cli).Handshake()
	if cerr != nil {
		c2.Close()
	}
	serr := <-done
	return cerr == nil && serr == nil
}

func withPQTLS(t *testing.T, cfgPath string, on bool) {
	t.Helper()
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), `"require_pq_tls": true,`, "", 1)
	if on {
		s = strings.Replace(s, "{", `{ "require_pq_tls": true,`, 1)
	}
	if err := os.WriteFile(cfgPath, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReloadAppliesRequirePQTLS is #886: require_pq_tls takes effect on a
// reload, for real handshakes, in both directions, and a reload that turns it
// on under GODEBUG=tlsmlkem=0 is refused with the previous value kept. Not
// parallel: it sets the environment.
func TestReloadAppliesRequirePQTLS(t *testing.T) {
	cfgPath := writeSignerConfig(t, 0, `"ops"`)
	certFile, keyFile, caFile, clientCert, pool := pqPKI(t)

	req := &auth.PQRequirement{}
	serverCfg, err := auth.ServerTLSConfig(certFile, keyFile, caFile, auth.RequirePQKexLive(req))
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{cfgPath: cfgPath, grants: signer.NewGrantStore(), pqTLS: req}

	client := func(curves ...tls.CurveID) *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{clientCert}, RootCAs: pool, ServerName: "localhost",
			MinVersion: tls.VersionTLS13, CurvePreferences: curves,
		}
	}
	classical := client(tls.X25519)
	hybrid := client(tls.X25519MLKEM768)

	if _, err := srv.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !handshakeOK(serverCfg, classical) || !handshakeOK(serverCfg, hybrid) {
		t.Fatal("setting never used: classical and hybrid clients must both connect")
	}

	withPQTLS(t, cfgPath, true)
	if _, err := srv.reload(); err != nil {
		t.Fatalf("reload with require_pq_tls: %v", err)
	}
	if handshakeOK(serverCfg, classical) {
		t.Fatal("after a reload that sets require_pq_tls, a classical client still connects")
	}
	if !handshakeOK(serverCfg, hybrid) {
		t.Fatal("after the reload a hybrid client must still connect")
	}

	withPQTLS(t, cfgPath, false)
	if _, err := srv.reload(); err != nil {
		t.Fatalf("reload without require_pq_tls: %v", err)
	}
	if !handshakeOK(serverCfg, classical) {
		t.Fatal("after a reload that unsets require_pq_tls, a classical client must connect again")
	}

	// A refused reload keeps the previous value: turn it on first, then try
	// the opposite under tlsmlkem=0 (off is always allowed) and the on case
	// from off.
	t.Setenv("GODEBUG", "tlsmlkem=0")
	withPQTLS(t, cfgPath, true)
	_, err = srv.reload()
	if err == nil || !strings.Contains(err.Error(), "require_pq_tls") || !strings.Contains(err.Error(), "tlsmlkem=0") {
		t.Fatalf("want a refusal naming require_pq_tls and tlsmlkem=0, got %v", err)
	}
	if req.Required() {
		t.Fatal("a refused reload turned the requirement on")
	}
	if _, err := srv.mutateAllow("web01", "^id$", true); err == nil {
		t.Fatal("a policy mutation must refuse the same file")
	}
}

func TestReloadWarnsOnRestartOnlyChange(t *testing.T) {
	t.Parallel()
	cfgPath := writeSignerConfig(t, 0, `"ops"`)
	running, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{cfgPath: cfgPath, grants: signer.NewGrantStore(), startup: running}

	if _, w, err := srv.reloadWarn(); err != nil || len(w) != 0 {
		t.Fatalf("unchanged file: warnings %q err %v", w, err)
	}
	raw, _ := os.ReadFile(cfgPath)
	edited := strings.Replace(string(raw), "{", `{ "audit_pq_key": "/x/pq.seed", "audit_checkpoint_entries": 5,`, 1)
	if err := os.WriteFile(cfgPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	_, w, err := srv.reloadWarn()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(w, "\n")
	for _, name := range []string{"audit_pq_key", "audit_checkpoint_entries"} {
		if !strings.Contains(joined, name+" changed") {
			t.Errorf("no warning for %s: %q", name, w)
		}
	}
	if len(w) != 2 {
		t.Errorf("want exactly 2 warnings, got %q", w)
	}
}
