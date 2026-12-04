package broker

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/luisgf/infrabroker/internal/audit"
	"github.com/luisgf/infrabroker/internal/signer"
	sshrun "github.com/luisgf/infrabroker/internal/ssh"
)

// kexTestHost starts an in-process SSH server (no client auth) restricted to
// the key exchanges in kex (nil keeps x/crypto's defaults, which include the
// post-quantum hybrid). Every exec exits 0. It returns the address and the
// authorized_keys-style host key to pin.
func kexTestHost(t *testing.T, kex []string) (addr, hostKey string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.KeyExchanges = kex
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					_ = nc.Close()
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							if req.Type == "exec" {
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								_ = ch.Close()
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
}

// kexEngine builds a local-mode engine whose only host, web01, is the given
// SSH server, with require_pq_kex set as requested.
func kexEngine(t *testing.T, addr, hostKey string, requirePQ bool) (*Engine, string) {
	t.Helper()
	cfg := redactEngineConfig(t, nil)
	cfg.Hosts = map[string]HostConfig{
		"web01": {Addr: addr, User: "deploy", Principal: "host:web01", HostKey: hostKey, RequirePQKex: requirePQ},
	}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e, cfg.AuditLog
}

// auditEntriesWithOutcome returns the entries of the audit log at path whose
// outcome is outcome.
func auditEntriesWithOutcome(t *testing.T, path, outcome string) []audit.Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 256*1024), 256*1024)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		if e.Outcome == outcome {
			out = append(out, e)
		}
	}
	return out
}

// TestExecuteAuditsNegotiatedKex pins that the executed record carries the key
// exchange the broker negotiated, so an operator can tell which connections the
// post-quantum hybrid protected and which fell back to a classical one (#864).
func TestExecuteAuditsNegotiatedKex(t *testing.T) {
	for _, tc := range []struct {
		name string
		kex  []string
		want string
	}{
		{"pq server", nil, sshrun.PQKeyExchange},
		{"classical server", []string{ssh.KeyExchangeCurve25519}, ssh.KeyExchangeCurve25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, hk := kexTestHost(t, tc.kex)
			e, auditPath := kexEngine(t, addr, hk, false)
			if _, err := e.Execute(context.Background(), Caller{ID: "alice"}, "web01", "uptime", 0, ExecOptions{}); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			got := auditEntriesWithOutcome(t, auditPath, "executed")
			if len(got) != 1 {
				t.Fatalf("executed records = %d, want 1", len(got))
			}
			if got[0].SSHKex != tc.want {
				t.Fatalf("ssh_kex = %q, want %q", got[0].SSHKex, tc.want)
			}
		})
	}
}

// TestOpenSessionAuditsNegotiatedKex pins the same for the session_open record.
func TestOpenSessionAuditsNegotiatedKex(t *testing.T) {
	addr, hk := kexTestHost(t, nil)
	e, auditPath := kexEngine(t, addr, hk, true)
	res, err := e.OpenSession(context.Background(), Caller{ID: "alice"}, "web01", "exec", 0, ExecOptions{})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = e.CloseSession(Caller{ID: "alice"}, res.SessionID) }()
	got := auditEntriesWithOutcome(t, auditPath, "session_open")
	if len(got) != 1 {
		t.Fatalf("session_open records = %d, want 1", len(got))
	}
	if got[0].SSHKex != sshrun.PQKeyExchange {
		t.Fatalf("ssh_kex = %q, want %q", got[0].SSHKex, sshrun.PQKeyExchange)
	}
}

// TestExecuteRequirePQKexRefusesClassicalHost pins the fail-closed path end to
// end: a host configured with require_pq_kex whose sshd lacks the hybrid is
// refused at the handshake, nothing runs, and the audit error names the
// requirement (#864).
func TestExecuteRequirePQKexRefusesClassicalHost(t *testing.T) {
	addr, hk := kexTestHost(t, []string{ssh.KeyExchangeCurve25519})
	e, auditPath := kexEngine(t, addr, hk, true)
	_, err := e.Execute(context.Background(), Caller{ID: "alice"}, "web01", "uptime", 0, ExecOptions{})
	if err == nil {
		t.Fatal("Execute ran over a classical key exchange on a host that requires the post-quantum hybrid")
	}
	if !errors.Is(err, ErrUpstream) || !strings.Contains(err.Error(), "require_pq_kex") {
		t.Fatalf("want an ErrUpstream naming require_pq_kex, got %v", err)
	}
	if n := len(auditEntriesWithOutcome(t, auditPath, "executed")); n != 0 {
		t.Fatalf("executed records = %d, want 0", n)
	}
	errs := auditEntriesWithOutcome(t, auditPath, "error")
	if len(errs) != 1 || !strings.Contains(errs[0].Err, "require_pq_kex") {
		t.Fatalf("want one error record naming require_pq_kex, got %+v", errs)
	}
}

// TestConnectivitySignatureCoversRequirePQKex pins that turning require_pq_kex
// on (or off) for a host changes its connectivity signature, so an open session
// that may have negotiated a classical key exchange is rejected at its next
// exec like any other route change, instead of outliving the new requirement
// (#864).
func TestConnectivitySignatureCoversRequirePQKex(t *testing.T) {
	e := engineForSessionTests(t)
	e.fetcher = &mutableHostFetcher{}
	e.hosts = map[string]signer.HostInfo{
		"target": {Addr: "t.example:22", User: "deploy", HostKey: "k"},
	}
	before, err := e.connectivitySignature("target")
	if err != nil {
		t.Fatalf("connectivitySignature: %v", err)
	}
	e.hosts = map[string]signer.HostInfo{
		"target": {Addr: "t.example:22", User: "deploy", HostKey: "k", RequirePQKex: true},
	}
	after, err := e.connectivitySignature("target")
	if err != nil {
		t.Fatalf("connectivitySignature: %v", err)
	}
	if before == after {
		t.Fatal("require_pq_kex must be part of the connectivity signature")
	}
}
