// Package pqsig is the one place infrabroker touches crypto/mldsa: it fixes the
// parameter set per use, loads a private key from a raw 32-byte seed file's
// bytes, parses a public key, and signs and verifies with a context string.
//
// It exists so every hybrid Ed25519 + ML-DSA signature in the system makes the
// same choices and the same checks: a fixed parameter set per use, exact sizes
// checked before any cryptography runs, and errors instead of panics on
// malformed input. The Ed25519 half stays with each caller, which already owns
// it.
//
// Two parameter sets, each chosen by what its signature protects:
//
//   - ML-DSA-44 for the sealed-exec envelope v2 (#867): KeyFromSeed,
//     ParsePublicKey, Verify, PublicKeySize, SignatureSize. An envelope lives
//     30 s, is paired with Ed25519, and travels in $SSH_ORIGINAL_COMMAND, so
//     size matters more than margin.
//   - ML-DSA-65 for the audit-chain checkpoints (#866): KeyFromSeed65,
//     ParsePublicKey65, Verify65, PublicKeySize65, SignatureSize65. The audit
//     log is evidence that must hold for years, and checkpoints are rare (one
//     per many records), so size is not a constraint and the larger margin
//     (NIST category 3) is worth it.
//
// Sign is shared: the private key carries its parameter set, and each use only
// ever builds keys through its own KeyFromSeed variant. Standard library only.
package pqsig

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

const (
	// SeedSize is the length of an ML-DSA private key seed (FIPS 204 ξ), the
	// same for every parameter set.
	SeedSize = mldsa.PrivateKeySize
	// PublicKeySize is the length of an encoded ML-DSA-44 public key.
	PublicKeySize = mldsa.MLDSA44PublicKeySize
	// SignatureSize is the length of an ML-DSA-44 signature.
	SignatureSize = mldsa.MLDSA44SignatureSize
	// PublicKeySize65 is the length of an encoded ML-DSA-65 public key.
	PublicKeySize65 = mldsa.MLDSA65PublicKeySize
	// SignatureSize65 is the length of an ML-DSA-65 signature.
	SignatureSize65 = mldsa.MLDSA65SignatureSize
	// maxContext is FIPS 204's bound on the context string.
	maxContext = 255
)

// paramSet bundles a parameter set with its sizes, so the checks below are
// written once for both sets.
type paramSet struct {
	name    string
	params  func() mldsa.Parameters
	pubSize int
	sigSize int
}

var (
	set44 = paramSet{"ML-DSA-44", mldsa.MLDSA44, PublicKeySize, SignatureSize}
	set65 = paramSet{"ML-DSA-65", mldsa.MLDSA65, PublicKeySize65, SignatureSize65}
)

// Params is the parameter set of the sealed-exec keys (ML-DSA-44).
func Params() mldsa.Parameters { return set44.params() }

// Params65 is the parameter set of the audit-checkpoint keys (ML-DSA-65).
func Params65() mldsa.Parameters { return set65.params() }

// KeyFromSeed builds the ML-DSA-44 private key from a seed file's bytes. The
// seed must be EXACTLY SeedSize bytes: unlike the Ed25519 seed loaders, which
// take the first 32 bytes of a longer file, a file of any other length is
// refused, so a wrong file (a PEM, a public key, a seed with a trailing
// newline) is an error rather than a different key.
func KeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) { return set44.keyFromSeed(seed) }

// KeyFromSeed65 is KeyFromSeed for the ML-DSA-65 set (audit checkpoints).
func KeyFromSeed65(seed []byte) (*mldsa.PrivateKey, error) { return set65.keyFromSeed(seed) }

// ParsePublicKey decodes an encoded ML-DSA-44 public key.
func ParsePublicKey(raw []byte) (*mldsa.PublicKey, error) { return set44.parsePublicKey(raw) }

// ParsePublicKey65 decodes an encoded ML-DSA-65 public key.
func ParsePublicKey65(raw []byte) (*mldsa.PublicKey, error) { return set65.parsePublicKey(raw) }

// Verify reports whether sig is a valid ML-DSA-44 signature of msg by pk under
// context. It returns an error, never panics, on a nil key, a key of another
// parameter set, or a signature of the wrong size.
func Verify(pk *mldsa.PublicKey, msg, sig []byte, context string) error {
	return set44.verify(pk, msg, sig, context)
}

// Verify65 is Verify for the ML-DSA-65 set, with the same guarantees.
func Verify65(pk *mldsa.PublicKey, msg, sig []byte, context string) error {
	return set65.verify(pk, msg, sig, context)
}

func (s paramSet) keyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("pqsig: ML-DSA seed must be exactly %d bytes, got %d", SeedSize, len(seed))
	}
	sk, err := mldsa.NewPrivateKey(s.params(), seed)
	if err != nil {
		return nil, fmt.Errorf("pqsig: %w", err)
	}
	return sk, nil
}

func (s paramSet) parsePublicKey(raw []byte) (*mldsa.PublicKey, error) {
	if len(raw) != s.pubSize {
		return nil, fmt.Errorf("pqsig: %s public key must be %d bytes, got %d", s.name, s.pubSize, len(raw))
	}
	pk, err := mldsa.NewPublicKey(s.params(), raw)
	if err != nil {
		return nil, fmt.Errorf("pqsig: %w", err)
	}
	return pk, nil
}

func (s paramSet) verify(pk *mldsa.PublicKey, msg, sig []byte, context string) error {
	if pk == nil {
		return errors.New("pqsig: nil ML-DSA public key")
	}
	// No pk.Parameters() check: it PANICS on a zero-value PublicKey. The
	// signature-size check below pins the expected set from our side, and
	// mldsa.Verify itself refuses, with an error, a zero key and a signature
	// whose size does not match the key's parameter set (so a key of the other
	// set fails there).
	if len(sig) != s.sigSize {
		return fmt.Errorf("pqsig: %s signature must be %d bytes, got %d", s.name, s.sigSize, len(sig))
	}
	if len(context) > maxContext {
		return fmt.Errorf("pqsig: context is %d bytes, at most %d allowed", len(context), maxContext)
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("pqsig: %w", err)
	}
	return nil
}

// Sign signs msg under the given context string (hedged, the FIPS 204
// default) with sk, in sk's own parameter set. The context separates signature
// domains the way a domain prefix does for Ed25519; callers should use both
// (or, when the Ed25519 half must sign the exact same bytes, put the domain in
// the message and pass an empty context).
func Sign(sk *mldsa.PrivateKey, msg []byte, context string) ([]byte, error) {
	if sk == nil {
		return nil, errors.New("pqsig: nil ML-DSA private key")
	}
	if len(context) > maxContext {
		return nil, fmt.Errorf("pqsig: context is %d bytes, at most %d allowed", len(context), maxContext)
	}
	sig, err := sk.Sign(nil, msg, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("pqsig: %w", err)
	}
	return sig, nil
}
