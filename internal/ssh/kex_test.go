package ssh

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// classicalOnly stands in for an sshd without the post-quantum hybrid
// (OpenSSH < 9.9): it offers only classical key exchanges.
var classicalOnly = []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}

// TestDialNegotiatesPQKexByDefault pins that a hop with no requirement still
// negotiates the post-quantum hybrid when the server offers it (x/crypto's
// default order), and that Dial records it (#864).
func TestDialNegotiatesPQKexByDefault(t *testing.T) {
	addr, hk := testSSHServer(t, 0)
	conn, err := dialWithin(context.Background(), t, []Hop{hopTo(t, addr, hk)}, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if want := []string{PQKeyExchange}; !slices.Equal(conn.KeyExchanges, want) {
		t.Fatalf("KeyExchanges = %q, want %q", conn.KeyExchanges, want)
	}
	if got := conn.KeyExchangeSummary(); got != PQKeyExchange {
		t.Fatalf("KeyExchangeSummary = %q, want %q", got, PQKeyExchange)
	}
}

// TestDialRecordsClassicalFallback pins the downgrade the issue is about: with
// no requirement, a server without the hybrid is still reached, over a
// classical key exchange, and that is what Dial records (#864).
func TestDialRecordsClassicalFallback(t *testing.T) {
	addr, hk := testSSHServerKex(t, 0, classicalOnly)
	conn, err := dialWithin(context.Background(), t, []Hop{hopTo(t, addr, hk)}, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if want := []string{ssh.KeyExchangeCurve25519}; !slices.Equal(conn.KeyExchanges, want) {
		t.Fatalf("KeyExchanges = %q, want %q", conn.KeyExchanges, want)
	}
}

// TestDialRequirePQKexRefusesClassicalServer pins the fail-closed gate: a hop
// with RequirePQKex against a server without the hybrid fails the handshake,
// with an error that names the requirement, instead of downgrading (#864).
func TestDialRequirePQKexRefusesClassicalServer(t *testing.T) {
	addr, hk := testSSHServerKex(t, 0, classicalOnly)
	h := hopTo(t, addr, hk)
	h.RequirePQKex = true
	conn, err := dialWithin(context.Background(), t, []Hop{h}, 2*time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("Dial succeeded over a classical key exchange although the hop requires the post-quantum hybrid")
	}
	if !strings.Contains(err.Error(), "require_pq_kex") || !strings.Contains(err.Error(), PQKeyExchange) {
		t.Fatalf("error does not explain the requirement: %v", err)
	}
	var neg *ssh.AlgorithmNegotiationError
	if !errors.As(err, &neg) {
		t.Fatalf("error does not wrap the negotiation failure: %v", err)
	}
}

// TestDialRequirePQKexAcceptsPQServer pins that the requirement does not get in
// the way of a server that supports the hybrid.
func TestDialRequirePQKexAcceptsPQServer(t *testing.T) {
	addr, hk := testSSHServer(t, 0)
	h := hopTo(t, addr, hk)
	h.RequirePQKex = true
	conn, err := dialWithin(context.Background(), t, []Hop{h}, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if want := []string{PQKeyExchange}; !slices.Equal(conn.KeyExchanges, want) {
		t.Fatalf("KeyExchanges = %q, want %q", conn.KeyExchanges, want)
	}
}

// TestDialKexPerHopViaBastion pins that each hop is negotiated and recorded on
// its own, in chain order: the bastion hop and the tunnelled target hop are
// separate SSH handshakes, and only the target hop protects the traffic past
// the bastion. The requirement is per hop too: a classical bastion does not
// stop a target that requires the hybrid, and vice versa (#864).
func TestDialKexPerHopViaBastion(t *testing.T) {
	bastionAddr, bastionKey := testSSHServerKex(t, 0, classicalOnly)
	targetAddr, targetKey := testSSHServer(t, 0)

	bastion := hopTo(t, bastionAddr, bastionKey)
	target := hopTo(t, targetAddr, targetKey)
	target.RequirePQKex = true
	conn, err := dialWithin(context.Background(), t, []Hop{bastion, target}, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	want := []string{ssh.KeyExchangeCurve25519, PQKeyExchange}
	if !slices.Equal(conn.KeyExchanges, want) {
		t.Fatalf("KeyExchanges = %q, want %q", conn.KeyExchanges, want)
	}
	if got, wantSum := conn.KeyExchangeSummary(), strings.Join(want, ","); got != wantSum {
		t.Fatalf("KeyExchangeSummary = %q, want %q", got, wantSum)
	}

	// The same classical bastion, now required to be post-quantum, fails.
	bastion.RequirePQKex = true
	conn2, err := dialWithin(context.Background(), t, []Hop{bastion, target}, 2*time.Second)
	if err == nil {
		conn2.Close()
		t.Fatal("Dial succeeded through a classical bastion that requires the post-quantum hybrid")
	}
	if !strings.Contains(err.Error(), "require_pq_kex") {
		t.Fatalf("error does not explain the requirement: %v", err)
	}
}
