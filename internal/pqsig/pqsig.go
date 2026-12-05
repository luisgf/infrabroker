// Package pqsig is the one place infrabroker touches crypto/mldsa: it fixes the
// parameter set (ML-DSA-44), loads a private key from a raw 32-byte seed file's
// bytes, parses a public key, and signs and verifies with a context string.
//
// It exists so every hybrid Ed25519 + ML-DSA signature in the system (the
// sealed-exec envelope v2, #867; the audit-chain checkpoints, #866) makes the
// same choices and the same checks: one parameter set, exact sizes checked
// before any cryptography runs, and errors instead of panics on malformed
// input. The Ed25519 half stays with each caller, which already owns it.
//
// ML-DSA-44 rather than -65: every current use is either short-lived (an
// envelope lives 30 s) or paired with Ed25519, and size matters (an envelope
// travels in $SSH_ORIGINAL_COMMAND). Standard library only.
package pqsig

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

const (
	// SeedSize is the length of an ML-DSA private key seed (FIPS 204 ξ).
	SeedSize = mldsa.PrivateKeySize
	// PublicKeySize is the length of an encoded ML-DSA-44 public key.
	PublicKeySize = mldsa.MLDSA44PublicKeySize
	// SignatureSize is the length of an ML-DSA-44 signature.
	SignatureSize = mldsa.MLDSA44SignatureSize
	// maxContext is FIPS 204's bound on the context string.
	maxContext = 255
)

// Params is the parameter set every infrabroker ML-DSA key uses.
func Params() mldsa.Parameters { return mldsa.MLDSA44() }

// KeyFromSeed builds the ML-DSA-44 private key from a seed file's bytes. The
// seed must be EXACTLY SeedSize bytes: unlike the Ed25519 seed loaders, which
// take the first 32 bytes of a longer file, a file of any other length is
// refused, so a wrong file (a PEM, a public key, a seed with a trailing
// newline) is an error rather than a different key.
func KeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("pqsig: ML-DSA seed must be exactly %d bytes, got %d", SeedSize, len(seed))
	}
	sk, err := mldsa.NewPrivateKey(Params(), seed)
	if err != nil {
		return nil, fmt.Errorf("pqsig: %w", err)
	}
	return sk, nil
}

// ParsePublicKey decodes an encoded ML-DSA-44 public key.
func ParsePublicKey(raw []byte) (*mldsa.PublicKey, error) {
	if len(raw) != PublicKeySize {
		return nil, fmt.Errorf("pqsig: ML-DSA-44 public key must be %d bytes, got %d", PublicKeySize, len(raw))
	}
	pk, err := mldsa.NewPublicKey(Params(), raw)
	if err != nil {
		return nil, fmt.Errorf("pqsig: %w", err)
	}
	return pk, nil
}

// Sign signs msg under the given context string (hedged, the FIPS 204
// default). The context separates signature domains the way a domain prefix
// does for Ed25519; callers should use both.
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

// Verify reports whether sig is a valid ML-DSA-44 signature of msg by pk under
// context. It returns an error, never panics, on a nil key, a key of another
// parameter set, or a signature of the wrong size.
func Verify(pk *mldsa.PublicKey, msg, sig []byte, context string) error {
	if pk == nil {
		return errors.New("pqsig: nil ML-DSA public key")
	}
	// No pk.Parameters() check: it PANICS on a zero-value PublicKey. The
	// signature-size check below pins ML-DSA-44 from our side, and mldsa.Verify
	// itself refuses, with an error, a zero key and a signature whose size does
	// not match the key's parameter set.
	if len(sig) != SignatureSize {
		return fmt.Errorf("pqsig: ML-DSA-44 signature must be %d bytes, got %d", SignatureSize, len(sig))
	}
	if len(context) > maxContext {
		return fmt.Errorf("pqsig: context is %d bytes, at most %d allowed", len(context), maxContext)
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("pqsig: %w", err)
	}
	return nil
}
