package pqsig

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

func testKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	sk, err := KeyFromSeed(bytes.Repeat([]byte{b}, SeedSize))
	if err != nil {
		t.Fatalf("KeyFromSeed: %v", err)
	}
	return sk
}

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	sk := testKey(t, 1)
	sig, err := Sign(sk, []byte("msg"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), SignatureSize)
	}
	pk, err := ParsePublicKey(sk.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pk, []byte("msg"), sig, "ctx"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := Verify(pk, []byte("msh"), sig, "ctx"); err == nil {
		t.Error("a different message must not verify")
	}
	// The context is a signature domain: the same bytes signed for another
	// purpose must not verify here.
	if err := Verify(pk, []byte("msg"), sig, "other"); err == nil {
		t.Error("a signature under another context must not verify")
	}
	if err := Verify(testKey(t, 2).PublicKey(), []byte("msg"), sig, "ctx"); err == nil {
		t.Error("another key must not verify")
	}
}

// TestVerifyRejectsMalformedWithoutPanicking: every malformed input is an
// error. The shim verifies attacker-supplied signatures, so a panic there is a
// stack trace instead of a refusal.
func TestVerifyRejectsMalformedWithoutPanicking(t *testing.T) {
	t.Parallel()
	sk := testKey(t, 1)
	sig, err := Sign(sk, []byte("msg"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	pk65, err := mldsa.NewPublicKey(mldsa.MLDSA65(), make([]byte, mldsa.MLDSA65PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		pk  *mldsa.PublicKey
		sig []byte
		ctx string
	}{
		"nil key":           {nil, sig, "ctx"},
		"zero key":          {&mldsa.PublicKey{}, sig, "ctx"},
		"ML-DSA-65 key":     {pk65, sig, "ctx"},
		"nil signature":     {sk.PublicKey(), nil, "ctx"},
		"short signature":   {sk.PublicKey(), sig[:64], "ctx"},
		"long signature":    {sk.PublicKey(), append(append([]byte{}, sig...), 0), "ctx"},
		"oversized context": {sk.PublicKey(), sig, string(make([]byte, 256))},
	}
	for name, tc := range cases {
		if err := Verify(tc.pk, []byte("msg"), tc.sig, tc.ctx); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

func TestParsePublicKeyRejectsWrongSize(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 32, PublicKeySize - 1, PublicKeySize + 1, mldsa.MLDSA65PublicKeySize} {
		if _, err := ParsePublicKey(make([]byte, n)); err == nil {
			t.Errorf("a %d-byte public key must be refused", n)
		}
	}
}

func TestKeyFromSeedRequiresExactSize(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, SeedSize - 1, SeedSize + 1, 64} {
		if _, err := KeyFromSeed(make([]byte, n)); err == nil {
			t.Errorf("a %d-byte seed must be refused", n)
		}
	}
	// Same seed, same key: the seed file IS the key.
	if !testKey(t, 3).Equal(testKey(t, 3)) {
		t.Error("a seed must derive the same key every time")
	}
}

func TestSignRejectsBadInput(t *testing.T) {
	t.Parallel()
	if _, err := Sign(nil, []byte("m"), "ctx"); err == nil {
		t.Error("a nil key must be refused")
	}
	if _, err := Sign(testKey(t, 1), []byte("m"), string(make([]byte, 256))); err == nil {
		t.Error("a context over 255 bytes must be refused")
	}
}
