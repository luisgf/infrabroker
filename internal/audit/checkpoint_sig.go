package audit

// The hybrid signature of a checkpoint (#866): an Ed25519 signature (the
// log's audit_key) and an ML-DSA-65 signature (audit_pq_key) over the SAME
// bytes, valid only if both verify, so it holds while either algorithm does.
// The ML-DSA half goes through internal/pqsig with an empty context: the domain
// is in the message (checkpointDomain), where the Ed25519 half sees it too.

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

// LoadCheckpointKey reads an audit_pq_key file: exactly pqsig.SeedSize raw
// bytes, the seed of an ML-DSA-65 key. Any other length is refused rather
// than truncated, so a wrong file is an error, not a different key.
func LoadCheckpointKey(path string) (*mldsa.PrivateKey, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading ML-DSA key: %w", err)
	}
	key, err := pqsig.KeyFromSeed65(seed)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key %s: %w", path, err)
	}
	return key, nil
}

// signHybrid signs msg with both keys.
func signHybrid(ed ed25519.PrivateKey, pq *mldsa.PrivateKey, msg []byte) (edSig, pqSig []byte, err error) {
	if len(ed) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid Ed25519 audit key")
	}
	pqSig, err = pqsig.Sign(pq, msg, "")
	if err != nil {
		return nil, nil, err
	}
	return ed25519.Sign(ed, msg), pqSig, nil
}

// verifyHybrid returns nil only if BOTH signatures over msg are valid, and
// reports both reasons when both fail. It never panics: ed25519.Verify panics
// on a wrong-sized public key, so sizes are checked first, and pqsig.Verify65
// returns errors for a nil or zero key, a key of another set and a signature of
// the wrong size.
func verifyHybrid(ed ed25519.PublicKey, pq *mldsa.PublicKey, msg, edSig, pqSig []byte) error {
	var errs []error
	switch {
	case len(ed) != ed25519.PublicKeySize:
		errs = append(errs, fmt.Errorf("Ed25519 public key is %d bytes, want %d", len(ed), ed25519.PublicKeySize))
	case len(edSig) != ed25519.SignatureSize:
		errs = append(errs, fmt.Errorf("Ed25519 signature is %d bytes, want %d", len(edSig), ed25519.SignatureSize))
	case !ed25519.Verify(ed, msg, edSig):
		errs = append(errs, errors.New("Ed25519 signature invalid"))
	}
	if err := pqsig.Verify65(pq, msg, pqSig, ""); err != nil {
		errs = append(errs, fmt.Errorf("ML-DSA-65 signature invalid: %w", err))
	}
	return errors.Join(errs...)
}
