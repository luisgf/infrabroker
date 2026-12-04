package auth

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
	"slices"
	"testing"
	"time"
)

// testPKI is a throwaway CA with a server and a client leaf, written as PEM
// files because the configs under test load from paths.
type testPKI struct {
	caFile, serverCert, serverKey, clientCert, clientKey string
	pool                                                 *x509.CertPool
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	p := testPKI{caFile: filepath.Join(dir, "ca.crt"), pool: x509.NewCertPool()}
	p.pool.AddCert(caCert)
	writePEM(t, p.caFile, "CERTIFICATE", caDER)

	leaf := func(name string, serial int64, eku x509.ExtKeyUsage) (certFile, keyFile string) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		writePEM(t, certFile, "CERTIFICATE", der)
		writePEM(t, keyFile, "PRIVATE KEY", keyDER)
		return certFile, keyFile
	}
	p.serverCert, p.serverKey = leaf("server", 2, x509.ExtKeyUsageServerAuth)
	p.clientCert, p.clientKey = leaf("client", 3, x509.ExtKeyUsageClientAuth)
	return p
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// handshake runs a TLS handshake between srv and cli over an in-memory pipe
// and returns the key exchange each side negotiated, or the first error.
func handshake(t *testing.T, srv, cli *tls.Config) (srvCurve, cliCurve tls.CurveID, err error) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)

	cli = cli.Clone()
	cli.ServerName = "localhost"
	s, c := tls.Server(c1, srv), tls.Client(c2, cli)
	srvErr := make(chan error, 1)
	go func() {
		err := s.Handshake()
		if err != nil {
			c1.Close() // unblock the client
		}
		srvErr <- err
	}()
	cliErr := c.Handshake()
	if cliErr != nil {
		c2.Close() // unblock the server
	}
	if sErr := <-srvErr; cliErr == nil && sErr != nil {
		cliErr = sErr
	}
	if cliErr != nil {
		return 0, 0, cliErr
	}
	return s.ConnectionState().CurveID, c.ConnectionState().CurveID, nil
}

func mustServerTLS(t *testing.T, p testPKI) *tls.Config {
	t.Helper()
	cfg, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	return cfg
}

func mustClientTLS(t *testing.T, p testPKI) *tls.Config {
	t.Helper()
	cfg, err := ClientTLSConfig(p.clientCert, p.clientKey, p.caFile)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	return cfg
}

// TestClientTLSConfigOffersOnlyPQKeyExchanges pins the client-side gate: our
// clients offer nothing but the ML-KEM hybrids (#865).
func TestClientTLSConfigOffersOnlyPQKeyExchanges(t *testing.T) {
	p := newTestPKI(t)
	cfg := mustClientTLS(t, p)
	if len(cfg.CurvePreferences) == 0 {
		t.Fatal("ClientTLSConfig must set CurvePreferences; Go's defaults include classical key exchanges")
	}
	for _, c := range cfg.CurvePreferences {
		if !slices.Contains(pqKeyExchanges, c) {
			t.Errorf("ClientTLSConfig offers classical key exchange %v", c)
		}
	}
}

// TestInternalMTLSNegotiatesPQ is the end-to-end regression test for the
// internal links: broker / control plane / broker-ctl (ClientTLSConfig) to
// signer / control plane (ServerTLSConfig) negotiate X25519MLKEM768 (#865).
func TestInternalMTLSNegotiatesPQ(t *testing.T) {
	p := newTestPKI(t)
	srvCurve, cliCurve, err := handshake(t, mustServerTLS(t, p), mustClientTLS(t, p))
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if srvCurve != tls.X25519MLKEM768 || cliCurve != tls.X25519MLKEM768 {
		t.Fatalf("negotiated server=%v client=%v, want X25519MLKEM768", srvCurve, cliCurve)
	}
}

// TestServerTLSConfigsPreferPQForDefaultClients pins that both server configs
// keep Go's default key exchanges, which prefer the hybrid: a plain Go client
// with no CurvePreferences negotiates X25519MLKEM768. Setting CurvePreferences
// on a server would break this (#865).
func TestServerTLSConfigsPreferPQForDefaultClients(t *testing.T) {
	p := newTestPKI(t)
	noClientAuth, err := ServerTLSConfigNoClientAuth(p.serverCert, p.serverKey)
	if err != nil {
		t.Fatalf("ServerTLSConfigNoClientAuth: %v", err)
	}
	clientCert, err := tls.LoadX509KeyPair(p.clientCert, p.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	defaultClient := &tls.Config{RootCAs: p.pool, Certificates: []tls.Certificate{clientCert}}
	for name, srv := range map[string]*tls.Config{
		"ServerTLSConfig":             mustServerTLS(t, p),
		"ServerTLSConfigNoClientAuth": noClientAuth,
	} {
		if len(srv.CurvePreferences) != 0 {
			t.Errorf("%s sets CurvePreferences %v; servers must keep Go's defaults", name, srv.CurvePreferences)
		}
		srvCurve, _, err := handshake(t, srv, defaultClient)
		if err != nil {
			t.Fatalf("%s: handshake: %v", name, err)
		}
		if srvCurve != tls.X25519MLKEM768 {
			t.Errorf("%s negotiated %v with a default Go client, want X25519MLKEM768", name, srvCurve)
		}
	}
}

// TestServerTLSConfigAcceptsClassicalClients pins the compatibility half of
// the decision: a third-party client without the hybrid (curl on OpenSSL <
// 3.5, an agent on an older runtime) can still reach our servers (#865).
func TestServerTLSConfigAcceptsClassicalClients(t *testing.T) {
	p := newTestPKI(t)
	classical := mustClientTLS(t, p).Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	srvCurve, _, err := handshake(t, mustServerTLS(t, p), classical)
	if err != nil {
		t.Fatalf("a classical client must still be able to connect: %v", err)
	}
	if srvCurve != tls.X25519 {
		t.Fatalf("negotiated %v, want X25519", srvCurve)
	}
}

// TestClientTLSConfigRefusesClassicalServer pins the fail-closed gate: our
// client refuses a server (or a proxy in front of it) that offers no hybrid,
// instead of downgrading (#865).
func TestClientTLSConfigRefusesClassicalServer(t *testing.T) {
	p := newTestPKI(t)
	classicalServer := mustServerTLS(t, p).Clone()
	classicalServer.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	if _, _, err := handshake(t, classicalServer, mustClientTLS(t, p)); err == nil {
		t.Fatal("ClientTLSConfig completed a handshake with a server that offers no post-quantum key exchange")
	}
}

// TestClientTLSConfigFailsClosedUnderTLSMLKEMOff pins that GODEBUG=tlsmlkem=0
// on a client makes it fail rather than silently negotiate a classical key
// exchange: the setting removes the hybrids from Go's defaults, and the
// client's CurvePreferences only filter those defaults (#865). Not parallel:
// it changes the process environment.
func TestClientTLSConfigFailsClosedUnderTLSMLKEMOff(t *testing.T) {
	p := newTestPKI(t)
	srv, cli := mustServerTLS(t, p), mustClientTLS(t, p)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	if _, _, err := handshake(t, srv, cli); err == nil {
		t.Fatal("with GODEBUG=tlsmlkem=0 the client must fail closed, not downgrade")
	}
}
