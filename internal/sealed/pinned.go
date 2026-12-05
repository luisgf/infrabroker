package sealed

// pinned.go — the shim's pinned-key file (/etc/infrabroker/envelope.pub).
//
// The file is a list of lines; blank lines and full-line "#" comments are
// ignored. Each remaining line is one of:
//
//	<base64 of 32 bytes>               a v1 key: Ed25519 only, verifies v1 envelopes
//	mldsa44-ed25519 <base64 of 1344>   a v2 PAIR: Ed25519 (32) || ML-DSA-44 (1312),
//	                                   verifies v2 envelopes only
//	min-version 2                      refuse v1 envelopes on this host
//
// A pair is ONE token on purpose: the two public keys are pinned, parsed and
// matched as a unit, so no edit to the file can combine the Ed25519 half of
// one pinned key with the ML-DSA half of another. A v1 line never verifies a
// v2 envelope and a pair never verifies a v1 envelope, so "does this host
// still accept v1?" has a one-line answer: only if it pins a v1 key and does
// not say min-version 2.

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

// PairTag is the type tag of a v2 pinned key pair line.
const PairTag = "mldsa44-ed25519"

// minVersionDirective is the directive that disables v1 on a host.
const minVersionDirective = "min-version"

// pairLen is the decoded length of a pair line's blob.
const pairLen = ed25519.PublicKeySize + pqsig.PublicKeySize

// PinnedPair is one v2 pinned key: an Ed25519 and an ML-DSA-44 public key that
// verify a v2 envelope only together.
type PinnedPair struct {
	Ed25519 ed25519.PublicKey
	MLDSA   *mldsa.PublicKey
}

// Pinned is a parsed pinned-key file.
type Pinned struct {
	V1    []ed25519.PublicKey // bare lines: verify v1 envelopes only
	Pairs []PinnedPair        // mldsa44-ed25519 lines: verify v2 envelopes only
	// MinVersion is the oldest envelope format the host accepts: 0 or 1 = v1
	// and v2 (the default, so a host upgraded from v1 keeps working with no
	// config change), 2 = v2 only.
	MinVersion int
}

// AcceptsV1 reports whether some v1 envelope could verify on this host.
func (p *Pinned) AcceptsV1() bool { return p.MinVersion < Version2 && len(p.V1) > 0 }

// check refuses a pinned set no envelope should be verified against. Every
// element is size-checked BEFORE any verification: ed25519.Verify PANICS on a
// key that is not exactly PublicKeySize bytes, so one malformed pinned entry
// must be a deliberate refusal, never a stack trace.
func (p *Pinned) check() error {
	// An empty set must fail with its own message: ranging over it would fail
	// closed only by accident, which invites a later refactor to "simplify" it.
	if p == nil || len(p.V1)+len(p.Pairs) == 0 {
		return errors.New("sealed: no pinned envelope public key")
	}
	for _, pub := range p.V1 {
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("sealed: invalid envelope public key")
		}
	}
	for _, pair := range p.Pairs {
		if len(pair.Ed25519) != ed25519.PublicKeySize || pair.MLDSA == nil {
			return errors.New("sealed: invalid envelope public key pair")
		}
	}
	return nil
}

// PublicKeyString renders a v1 envelope public key in the one-line base64 form
// the shim reads from its pinned key file. The signer logs it at startup so an
// operator can pin it on sealed hosts.
func PublicKeyString(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// PairString renders a v2 pinned key pair as its one-line form:
// "mldsa44-ed25519 " + base64(Ed25519 public key || ML-DSA-44 public key).
func PairString(ed ed25519.PublicKey, ml *mldsa.PublicKey) string {
	blob := make([]byte, 0, pairLen)
	blob = append(blob, ed...)
	blob = append(blob, ml.Bytes()...)
	return PairTag + " " + base64.StdEncoding.EncodeToString(blob)
}

// ParsePublicKey reads the one-line base64 form written by PublicKeyString.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("sealed: envelope public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("sealed: envelope public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePair reads the one-line form written by PairString.
func ParsePair(s string) (PinnedPair, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 || fields[0] != PairTag {
		return PinnedPair{}, fmt.Errorf("sealed: envelope key pair must read %q followed by one base64 token", PairTag)
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return PinnedPair{}, fmt.Errorf("sealed: envelope key pair is not valid base64: %w", err)
	}
	if len(raw) != pairLen {
		return PinnedPair{}, fmt.Errorf("sealed: envelope key pair must be %d bytes (Ed25519 %d + ML-DSA-44 %d), got %d",
			pairLen, ed25519.PublicKeySize, pqsig.PublicKeySize, len(raw))
	}
	ml, err := pqsig.ParsePublicKey(raw[ed25519.PublicKeySize:])
	if err != nil {
		return PinnedPair{}, fmt.Errorf("sealed: envelope key pair: %w", err)
	}
	ed := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(ed, raw[:ed25519.PublicKeySize])
	return PinnedPair{Ed25519: ed, MLDSA: ml}, nil
}

// ParsePublicKeys reads a pinned-key file holding v1 keys only: one base64 key
// per line (the form PublicKeyString writes), with blank lines and full-line
// "#" comments ignored. A single-key file — every file deployed before rotation
// support existed — parses to a one-element slice. A v2 pair or a directive is
// an error here; the shim reads the file with ParsePinned.
func ParsePublicKeys(s string) ([]ed25519.PublicKey, error) {
	p, err := ParsePinned(s)
	if err != nil {
		return nil, err
	}
	if len(p.Pairs) > 0 || p.MinVersion != 0 {
		return nil, errors.New("sealed: envelope public key file holds v2 entries; read it with ParsePinned")
	}
	return p.V1, nil
}

// ParsePinned reads a pinned-key file (format in the comment at the top of
// this file).
//
// It is strictly FAIL-CLOSED: any non-blank, non-comment line that is not a
// valid entry rejects the WHOLE file, and a file that yields no keys is an
// error. Skipping bad lines best-effort would be the one genuinely dangerous
// variant: during a rotation a single corrupted byte in the newly appended line
// would silently leave the host trusting only the OUTGOING key, commands would
// keep working, and the operator would complete the rotation — retiring the
// only key the host actually trusted. Rejecting the file turns that into a loud
// refusal on the host being rotated, which is the failure an operator can see
// and fix.
//
// "min-version 2" next to a v1 key is refused too: the file would claim v1 is
// off while pinning a key whose only use is v1, and the operator who reads it
// cannot tell which of the two lines is the mistake.
func ParsePinned(s string) (*Pinned, error) {
	p := &Pinned{}
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := p.parseLine(line); err != nil {
			return nil, fmt.Errorf("sealed: envelope public key file, line %d: %w", i+1, err)
		}
	}
	if len(p.V1)+len(p.Pairs) == 0 {
		return nil, errors.New("sealed: envelope public key file contains no key")
	}
	if p.MinVersion >= Version2 && len(p.V1) > 0 {
		return nil, fmt.Errorf("sealed: envelope public key file says %s %d but pins %d v1 (Ed25519-only) key(s); remove them or the directive",
			minVersionDirective, p.MinVersion, len(p.V1))
	}
	return p, nil
}

func (p *Pinned) parseLine(line string) error {
	fields := strings.Fields(line)
	switch fields[0] {
	case PairTag:
		pair, err := ParsePair(line)
		if err != nil {
			return err
		}
		p.Pairs = append(p.Pairs, pair)
	case minVersionDirective:
		if p.MinVersion != 0 {
			return fmt.Errorf("duplicate %s directive", minVersionDirective)
		}
		if len(fields) != 2 || (fields[1] != "1" && fields[1] != "2") {
			return fmt.Errorf("%s must be followed by 1 or 2", minVersionDirective)
		}
		p.MinVersion = int(fields[1][0] - '0')
	default:
		key, err := ParsePublicKey(line)
		if err != nil {
			return err
		}
		p.V1 = append(p.V1, key)
	}
	return nil
}
