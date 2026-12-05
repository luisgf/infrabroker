package auth

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// recordingReporter is a KexReporter whose log lines are captured.
func recordingReporter() (*KexReporter, func() []string) {
	k := NewKexReporter("test")
	var mu sync.Mutex
	var lines []string
	k.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	return k, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
}

func TestKexReporterReportsClassicalOncePerIdentity(t *testing.T) {
	t.Parallel()
	k, lines := recordingReporter()
	classical := &tls.ConnectionState{CurveID: tls.X25519}
	for range 5 {
		k.Observe("agent-a", classical)
	}
	k.Observe("agent-b", classical)
	got := lines()
	if len(got) != 2 {
		t.Fatalf("got %d lines, want 2 (one per identity): %q", len(got), got)
	}
	if !strings.Contains(got[0], `"agent-a"`) || !strings.Contains(got[0], "X25519") {
		t.Errorf("line does not name the caller and the exchange: %q", got[0])
	}
}

func TestKexReporterIgnoresHybridsUnknownAndAnonymous(t *testing.T) {
	t.Parallel()
	k, lines := recordingReporter()
	for _, c := range pqKeyExchanges {
		k.Observe("pq-caller", &tls.ConnectionState{CurveID: c})
	}
	k.Observe("unknown-group", &tls.ConnectionState{})
	k.Observe("", &tls.ConnectionState{CurveID: tls.X25519})
	k.Observe("nil-state", nil)
	if got := lines(); len(got) != 0 {
		t.Fatalf("nothing should be reported, got %q", got)
	}
	if len(k.seen) != 0 {
		t.Fatalf("nothing should be remembered, got %d identities", len(k.seen))
	}
}

// TestKexReporterIsBounded pins that a flood of distinct identities cannot grow
// the map or the log without limit.
func TestKexReporterIsBounded(t *testing.T) {
	t.Parallel()
	k, lines := recordingReporter()
	classical := &tls.ConnectionState{CurveID: tls.CurveP256}
	for i := range 3 * maxKexIdentities {
		k.Observe(fmt.Sprintf("id-%d", i), classical)
	}
	if len(k.seen) != maxKexIdentities {
		t.Errorf("remembered %d identities, want the cap %d", len(k.seen), maxKexIdentities)
	}
	got := lines()
	if len(got) != maxKexIdentities+1 {
		t.Fatalf("got %d lines, want %d identities plus one overflow notice", len(got), maxKexIdentities+1)
	}
	if !strings.Contains(got[len(got)-1], "no further callers are reported") {
		t.Errorf("last line is not the overflow notice: %q", got[len(got)-1])
	}
}

func startKexServer(t *testing.T, srvCfg *tls.Config, h http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = srvCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func get(t *testing.T, ts *httptest.Server, cli *tls.Config) error {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cli}}
	defer c.CloseIdleConnections()
	resp, err := c.Get(ts.URL)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// TestKexMiddlewareReportsClassicalMTLSCallerOnce drives real handshakes: the
// classical caller is reported once across requests, a hybrid caller never.
func TestKexMiddlewareReportsClassicalMTLSCallerOnce(t *testing.T) {
	p := newTestPKI(t)
	k, lines := recordingReporter()
	ts := startKexServer(t, mustServerTLS(t, p), k.Middleware(CallerCNIdentity, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))

	pq := mustClientTLS(t, p)
	pq.RootCAs, pq.ServerName = p.pool, "localhost"
	classical := pq.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519}

	for range 3 {
		if err := get(t, ts, classical); err != nil {
			t.Fatalf("classical request: %v", err)
		}
		if err := get(t, ts, pq); err != nil {
			t.Fatalf("hybrid request: %v", err)
		}
	}
	got := lines()
	if len(got) != 1 || !strings.Contains(got[0], `"client"`) || !strings.Contains(got[0], "X25519") {
		t.Fatalf("want exactly one line naming the classical caller, got %q", got)
	}
}

func TestRequirePQKexRefusesClassicalAcceptsHybrid(t *testing.T) {
	p := newTestPKI(t)
	srv, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile, RequirePQKex(true))
	if err != nil {
		t.Fatal(err)
	}
	classical := mustClientTLS(t, p).Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	if _, _, err := handshake(t, srv, classical); err == nil {
		t.Fatal("a server with RequirePQKex accepted a classical-only client")
	}
	srvCurve, _, err := handshake(t, srv, mustClientTLS(t, p))
	if err != nil {
		t.Fatalf("a hybrid client must connect: %v", err)
	}
	if srvCurve != tls.X25519MLKEM768 {
		t.Errorf("negotiated %v, want X25519MLKEM768", srvCurve)
	}
}

func TestRequirePQKexNoClientAuthAndDefaultOff(t *testing.T) {
	p := newTestPKI(t)
	on, err := ServerTLSConfigNoClientAuth(p.serverCert, p.serverKey, RequirePQKex(true))
	if err != nil || len(on.CurvePreferences) == 0 {
		t.Fatalf("RequirePQKex(true): prefs=%v err=%v", on, err)
	}
	for _, c := range on.CurvePreferences {
		if !slices.Contains(pqKeyExchanges, c) {
			t.Errorf("RequirePQKex offers classical %v", c)
		}
	}
	off, err := ServerTLSConfigNoClientAuth(p.serverCert, p.serverKey, RequirePQKex(false))
	if err != nil || off.CurvePreferences != nil {
		t.Fatalf("RequirePQKex(false) must keep Go's defaults: prefs=%v err=%v", off.CurvePreferences, err)
	}
}

// TestRequirePQKexRefusesTLSMLKEMOff mirrors ClientTLSConfig: with
// GODEBUG=tlsmlkem=0 the requirement cannot be met, so the server refuses to
// start with an error naming the setting. Not parallel: it sets the env.
func TestRequirePQKexRefusesTLSMLKEMOff(t *testing.T) {
	p := newTestPKI(t)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	_, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile, RequirePQKex(true))
	if err == nil || !strings.Contains(err.Error(), "require_pq_tls") || !strings.Contains(err.Error(), "tlsmlkem=0") {
		t.Fatalf("want an error naming require_pq_tls and tlsmlkem=0, got %v", err)
	}
	if _, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile, RequirePQKex(false)); err != nil {
		t.Fatalf("without the setting the server still starts (warning only): %v", err)
	}
}

// TestRequirePQKexLiveFollowsTheRequirement is the reload contract (#886): a
// running server's requirement flips for new handshakes, in both directions,
// and a refused value leaves the previous one in force.
func TestRequirePQKexLiveFollowsTheRequirement(t *testing.T) {
	p := newTestPKI(t)
	var req PQRequirement
	srv, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile, RequirePQKexLive(&req))
	if err != nil {
		t.Fatal(err)
	}
	classical := mustClientTLS(t, p).Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}

	if _, _, err := handshake(t, srv, classical); err != nil {
		t.Fatalf("not required: a classical client must connect: %v", err)
	}
	if err := req.Set(true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := handshake(t, srv, classical); err == nil {
		t.Fatal("required after Set(true): a classical client was accepted")
	}
	if c, _, err := handshake(t, srv, mustClientTLS(t, p)); err != nil || c != tls.X25519MLKEM768 {
		t.Fatalf("required: a hybrid client must connect with X25519MLKEM768: %v %v", c, err)
	}
	if err := req.Set(false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := handshake(t, srv, classical); err != nil {
		t.Fatalf("turned off again: a classical client must connect: %v", err)
	}
}

// TestPQRequirementRefusesTLSMLKEMOff: under tlsmlkem=0 turning the
// requirement on is refused and the value in force does not change; turning it
// off still works. Not parallel: it sets the env.
func TestPQRequirementRefusesTLSMLKEMOff(t *testing.T) {
	var req PQRequirement
	t.Setenv("GODEBUG", "tlsmlkem=0")
	err := req.Set(true)
	if err == nil || !strings.Contains(err.Error(), "require_pq_tls") || !strings.Contains(err.Error(), "tlsmlkem=0") {
		t.Fatalf("want an error naming require_pq_tls and tlsmlkem=0, got %v", err)
	}
	if req.Required() {
		t.Fatal("a refused Set(true) changed the requirement")
	}
	if err := req.Check(true); err == nil {
		t.Fatal("Check(true) must refuse under tlsmlkem=0")
	}
	if err := req.Check(false); err != nil {
		t.Fatalf("Check(false): %v", err)
	}
}

// TestRequirePQKexLiveKeepsHTTP2 pins that switching the requirement on does
// not lose ALPN: the handshake config returned from GetConfigForClient is not
// the one http.Server adds h2 to, so it must carry the protocols itself.
func TestRequirePQKexLiveKeepsHTTP2(t *testing.T) {
	p := newTestPKI(t)
	var req PQRequirement
	srvCfg, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile, RequirePQKexLive(&req))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{TLSConfig: srvCfg, Handler: http.NotFoundHandler()}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	defer hs.Close()

	proto := func() string {
		cli := mustClientTLS(t, p).Clone()
		cli.ServerName = "localhost"
		cli.NextProtos = []string{"h2", "http/1.1"}
		c, err := tls.Dial("tcp", ln.Addr().String(), cli)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		return c.ConnectionState().NegotiatedProtocol
	}
	if got := proto(); got != "h2" {
		t.Fatalf("not required: ALPN = %q, want h2", got)
	}
	if err := req.Set(true); err != nil {
		t.Fatal(err)
	}
	if got := proto(); got != "h2" {
		t.Fatalf("required: ALPN = %q, want h2", got)
	}
}
