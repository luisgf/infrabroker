package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

// TestHybridRequiresBoth: one valid half is never enough, and malformed keys
// and signatures are errors, not panics.
func TestHybridRequiresBoth(t *testing.T) {
	t.Parallel()
	ed := testKey()
	pq := testPQKey(t, 7)
	edPub := testPub()
	msg := []byte("m")
	edSig, pqSig, err := signHybrid(ed, pq, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHybrid(edPub, pq.PublicKey(), msg, edSig, pqSig); err != nil {
		t.Fatalf("valid hybrid signature rejected: %v", err)
	}
	flip := func(b []byte) []byte {
		c := append([]byte(nil), b...)
		c[0] ^= 1
		return c
	}
	_, otherEd, _ := ed25519.GenerateKey(nil)
	pq44, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{7}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		ed     ed25519.PublicKey
		pq     *mldsa.PublicKey
		msg    []byte
		edSig  []byte
		pqSig  []byte
		wantIn string
	}{
		{"bad Ed25519 sig only", edPub, pq.PublicKey(), msg, flip(edSig), pqSig, "Ed25519 signature invalid"},
		{"bad ML-DSA sig only", edPub, pq.PublicKey(), msg, edSig, flip(pqSig), "ML-DSA-65 signature invalid"},
		{"other Ed25519 key", otherEd.Public().(ed25519.PublicKey), pq.PublicKey(), msg, edSig, pqSig, "Ed25519"},
		{"other ML-DSA key", edPub, testPQKey(t, 8).PublicKey(), msg, edSig, pqSig, "ML-DSA"},
		{"other message", edPub, pq.PublicKey(), []byte("n"), edSig, pqSig, "Ed25519"},
		{"short Ed25519 key", edPub[:10], pq.PublicKey(), msg, edSig, pqSig, "public key is 10 bytes"},
		{"nil Ed25519 key", nil, pq.PublicKey(), msg, edSig, pqSig, "public key is 0 bytes"},
		{"nil ML-DSA key", edPub, nil, msg, edSig, pqSig, "nil ML-DSA public key"},
		{"zero ML-DSA key", edPub, &mldsa.PublicKey{}, msg, edSig, pqSig, "ML-DSA"},
		{"ML-DSA-44 key", edPub, pq44.PublicKey(), msg, edSig, pqSig, "ML-DSA-65 signature invalid"},
		{"short Ed25519 sig", edPub, pq.PublicKey(), msg, edSig[:3], pqSig, "signature is 3 bytes"},
		{"nil ML-DSA sig", edPub, pq.PublicKey(), msg, edSig, nil, "ML-DSA-65 signature invalid"},
		{"truncated ML-DSA sig", edPub, pq.PublicKey(), msg, edSig, pqSig[:100], "ML-DSA-65 signature invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := verifyHybrid(tc.ed, tc.pq, tc.msg, tc.edSig, tc.pqSig)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Fatalf("error %q does not mention %q", err, tc.wantIn)
			}
		})
	}
}

func TestLoadCheckpointKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{5}, pqsig.SeedSize)
	good := filepath.Join(dir, "good.seed")
	if err := os.WriteFile(good, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := LoadCheckpointKey(good)
	if err != nil {
		t.Fatal(err)
	}
	if k.PublicKey().Parameters() != mldsa.MLDSA65() || !bytes.Equal(k.Bytes(), seed) {
		t.Fatal("loaded key is not the ML-DSA-65 key of its seed")
	}
	for name, content := range map[string][]byte{
		"short":   seed[:31],
		"newline": append(append([]byte(nil), seed...), '\n'),
		"empty":   nil,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCheckpointKey(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadCheckpointKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

// TestEnableCheckpointsRefusesOtherSet: an ML-DSA-44 key is never used for the
// audit checkpoints.
func TestEnableCheckpointsRefusesOtherSet(t *testing.T) {
	t.Parallel()
	l, _ := openTmp(t)
	pq44, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{7}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.EnableCheckpoints(pq44, 10, 0); err == nil {
		t.Fatal("an ML-DSA-44 key was accepted")
	}
}
