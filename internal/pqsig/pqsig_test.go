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

// TestMLDSA65 covers the audit-checkpoint set (#866) with the same checks as
// the sealed-exec set: round trip, exact sizes, and every malformed input
// (including a key or a signature of the OTHER set) refused without a panic.
func TestMLDSA65(t *testing.T) {
	t.Parallel()
	sk, err := KeyFromSeed65(bytes.Repeat([]byte{4}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if sk.PublicKey().Parameters() != Params65() {
		t.Fatalf("KeyFromSeed65 built a %s key", sk.PublicKey().Parameters())
	}
	sig, err := Sign(sk, []byte("msg"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize65 {
		t.Fatalf("signature is %d bytes, want %d", len(sig), SignatureSize65)
	}
	pk, err := ParsePublicKey65(sk.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify65(pk, []byte("msg"), sig, ""); err != nil {
		t.Fatalf("Verify65: %v", err)
	}
	// The same seed through the 44 loader is a different key of another set.
	sk44 := testKey(t, 4)
	sig44, err := Sign(sk44, []byte("msg"), "")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		pk  *mldsa.PublicKey
		sig []byte
		ctx string
	}{
		"nil key":             {nil, sig, ""},
		"zero key":            {&mldsa.PublicKey{}, sig, ""},
		"ML-DSA-44 key":       {sk44.PublicKey(), sig, ""},
		"ML-DSA-44 signature": {pk, sig44, ""},
		"other context":       {pk, sig, "x"},
		"nil signature":       {pk, nil, ""},
		"short signature":     {pk, sig[:64], ""},
		"flipped signature":   {pk, append([]byte{sig[0] ^ 1}, sig[1:]...), ""},
		"oversized context":   {pk, sig, string(make([]byte, 256))},
	}
	for name, tc := range cases {
		if err := Verify65(tc.pk, []byte("msg"), tc.sig, tc.ctx); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if err := Verify(sk44.PublicKey(), []byte("msg"), sig, ""); err == nil {
		t.Error("Verify accepted an ML-DSA-65 signature")
	}
	for _, n := range []int{0, PublicKeySize, PublicKeySize65 - 1, PublicKeySize65 + 1} {
		if _, err := ParsePublicKey65(make([]byte, n)); err == nil {
			t.Errorf("a %d-byte ML-DSA-65 public key must be refused", n)
		}
	}
	for _, n := range []int{0, SeedSize - 1, SeedSize + 1} {
		if _, err := KeyFromSeed65(make([]byte, n)); err == nil {
			t.Errorf("a %d-byte seed must be refused", n)
		}
	}
}
