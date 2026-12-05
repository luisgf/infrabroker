package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/sealed"
)

func envelopeTestMLKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{7}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealedPolicyV2() PolicyTable {
	p := sealedPolicy()
	v2 := p["sealed"]
	v2.EnvelopeVersion = sealed.Version2
	p["sealed-v2"] = v2
	return p
}

func preflight(host, cmd string) Intent {
	return Intent{
		Caller: "x", Host: host, Role: RoleTarget, Purpose: PurposeSession,
		SessionMode: SessionModeExec, Command: cmd,
		DryRun: true, Preflight: true, RequestedTTL: time.Minute,
	}
}

// TestSealedEnvelopeVersionPerHost: envelope_version 2 mints a hybrid envelope
// that verifies against the pinned pair; a host without it keeps getting v1,
// which is what keeps hosts on an old shim working.
func TestSealedEnvelopeVersionPerHost(t *testing.T) {
	t.Parallel()
	ed, ml := envelopeTestKey(t), envelopeTestMLKey(t)
	compiled, err := CompileHostPolicies(sealedPolicyV2(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	l := NewLocal(nil, compiled, 5*time.Minute).WithEnvelopeKey(ed).WithEnvelopeMLDSAKey(ml)
	edPub := ed.Public().(ed25519.PublicKey)
	pairs := &sealed.Pinned{Pairs: []sealed.PinnedPair{{Ed25519: edPub, MLDSA: ml.PublicKey()}}}

	issued, err := l.SignIntent(context.Background(), preflight("sealed-v2", "uptime"))
	if err != nil {
		t.Fatalf("SignIntent: %v", err)
	}
	env, err := sealed.VerifyPinned(pairs, issued.Envelope, "sealed-v2", time.Now())
	if err != nil {
		t.Fatalf("a v2 host's envelope must verify against the pinned pair: %v", err)
	}
	if env.Version != sealed.Version2 || env.Command != "uptime" {
		t.Errorf("envelope = %+v", env)
	}

	issued, err = l.SignIntent(context.Background(), preflight("sealed", "uptime"))
	if err != nil {
		t.Fatalf("SignIntent: %v", err)
	}
	if _, err := sealed.Verify(edPub, issued.Envelope, "sealed", time.Now()); err != nil {
		t.Errorf("a host without envelope_version must still get a v1 envelope: %v", err)
	}
}

// TestSealedV2WithoutMLDSAKeyFailsClosed: a v2 host never silently falls back
// to v1 (its shim may require v2); a missing ML-DSA key is a signer error.
func TestSealedV2WithoutMLDSAKeyFailsClosed(t *testing.T) {
	t.Parallel()
	l := NewLocal(nil, sealedPolicyV2(), 5*time.Minute).WithEnvelopeKey(envelopeTestKey(t))
	issued, err := l.SignIntent(context.Background(), preflight("sealed-v2", "uptime"))
	if err == nil {
		t.Fatalf("a v2 host with no envelope_mldsa_key must fail closed, got envelope %q", issued.Envelope)
	}
	var ce *CASignError
	if !errors.As(err, &ce) {
		t.Errorf("a missing envelope key is a signer-side error, got %T %v", err, err)
	}
}

// TestSealedEnvelopeTooLargeIsADenial: a command whose envelope cannot reach
// the shim is refused with its reason, not reported as a signer outage.
func TestSealedEnvelopeTooLargeIsADenial(t *testing.T) {
	t.Parallel()
	l := NewLocal(nil, sealedPolicyV2(), 5*time.Minute).WithEnvelopeKey(envelopeTestKey(t)).WithEnvelopeMLDSAKey(envelopeTestMLKey(t))
	for _, host := range []string{"sealed", "sealed-v2"} {
		issued, err := l.SignIntent(context.Background(), preflight(host, strings.Repeat("a", sealed.MaxWireLen)))
		if err != nil {
			t.Fatalf("%s: an over-long command must be a denial, not an error: %v", host, err)
		}
		if issued.Envelope != "" || issued.Decision == nil || issued.Decision.Allowed {
			t.Fatalf("%s: want a denied decision and no envelope, got %+v", host, issued)
		}
		if !strings.Contains(issued.Decision.Reason, "too long") {
			t.Errorf("%s: the reason must say why, got %q", host, issued.Decision.Reason)
		}
	}
}

// TestCompileRejectsBadEnvelopeVersion: an unsupported version, or one on a
// host that is not sealed, is a load error rather than a silent no-op.
func TestCompileRejectsBadEnvelopeVersion(t *testing.T) {
	t.Parallel()
	for name, hp := range map[string]HostPolicy{
		"version 3":           {Addr: "a:22", User: "u", SealedExec: true, EnvelopeVersion: 3},
		"negative":            {Addr: "a:22", User: "u", SealedExec: true, EnvelopeVersion: -1},
		"v2 on unsealed host": {Addr: "a:22", User: "u", EnvelopeVersion: 2},
		"v1 on unsealed host": {Addr: "a:22", User: "u", EnvelopeVersion: 1},
	} {
		if _, err := CompileHostPolicies(PolicyTable{"h": hp}, nil, nil); err == nil {
			t.Errorf("%s: must be rejected at load", name)
		}
	}
	for _, v := range []int{0, 1, 2} {
		hp := HostPolicy{Addr: "a:22", User: "u", SealedExec: true, EnvelopeVersion: v}
		if _, err := CompileHostPolicies(PolicyTable{"h": hp}, nil, nil); err != nil {
			t.Errorf("envelope_version %d on a sealed host must load: %v", v, err)
		}
	}
}
