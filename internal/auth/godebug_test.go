package auth

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// TestTLSMLKEMOff pins how the GODEBUG setting is resolved: the environment
// overrides the defaults compiled into the binary, and the last occurrence
// wins within each (#865).
func TestTLSMLKEMOff(t *testing.T) {
	cases := []struct {
		env, compiled string
		want          bool
	}{
		{"", "", false},
		{"tlsmlkem=0", "", true},
		{"tlsmlkem=1", "", false},
		{"http2client=0,tlsmlkem=0", "", true},
		{" tlsmlkem=0 ", "", true},
		{"tlsmlkem=0,tlsmlkem=1", "", false},
		{"tlsmlkem=1,tlsmlkem=0", "", true},
		{"", "tlsmlkem=0", true},
		{"tlsmlkem=1", "tlsmlkem=0", false},
		{"http2client=0", "tlsmlkem=0", true},
		{"tlsmlkem=0", "tlsmlkem=1", true},
		{"xtlsmlkem=0,tlsmlkemx=0", "", false},
	}
	for _, c := range cases {
		if got := tlsMLKEMOff(c.env, c.compiled); got != c.want {
			t.Errorf("tlsMLKEMOff(env=%q, compiled=%q) = %v, want %v", c.env, c.compiled, got, c.want)
		}
	}
}

// TestClientTLSConfigRefusesTLSMLKEMOff pins that the client refuses to build
// a config under GODEBUG=tlsmlkem=0, with an error naming the setting, rather
// than failing later with a bare handshake error. Not parallel: it changes the
// process environment.
func TestClientTLSConfigRefusesTLSMLKEMOff(t *testing.T) {
	p := newTestPKI(t)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	_, err := ClientTLSConfig(p.clientCert, p.clientKey, p.caFile)
	if err == nil || !strings.Contains(err.Error(), "tlsmlkem=0") {
		t.Fatalf("ClientTLSConfig under GODEBUG=tlsmlkem=0: err = %v, want an error naming tlsmlkem=0", err)
	}
}

// TestServerTLSConfigsWarnUnderTLSMLKEMOff pins that both server configs
// still load under GODEBUG=tlsmlkem=0 (third-party clients keep working) but
// log a warning, and stay quiet without it. Not parallel: it changes the
// process environment and the standard logger.
func TestServerTLSConfigsWarnUnderTLSMLKEMOff(t *testing.T) {
	p := newTestPKI(t)
	var buf bytes.Buffer
	prev, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(prevFlags) })

	build := map[string]func() error{
		"ServerTLSConfig": func() error {
			_, err := ServerTLSConfig(p.serverCert, p.serverKey, p.caFile)
			return err
		},
		"ServerTLSConfigNoClientAuth": func() error {
			_, err := ServerTLSConfigNoClientAuth(p.serverCert, p.serverKey)
			return err
		},
	}
	for name, fn := range build {
		t.Setenv("GODEBUG", "")
		buf.Reset()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s logged without tlsmlkem=0: %q", name, buf.String())
		}

		t.Setenv("GODEBUG", "tlsmlkem=0")
		buf.Reset()
		if err := fn(); err != nil {
			t.Fatalf("%s under tlsmlkem=0 must still load: %v", name, err)
		}
		if !strings.Contains(buf.String(), "warning: GODEBUG sets tlsmlkem=0") {
			t.Errorf("%s under tlsmlkem=0 logged %q, want the tlsmlkem warning", name, buf.String())
		}
	}
}
