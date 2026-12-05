// Package sealed implements the per-command authorization envelope behind
// "sealed exec" — host-enforced session commands (#144, THREAT_MODEL gap #1).
//
// Session exec filtering is otherwise broker-enforced: a compromised broker
// could simply skip the per-command preflight. On a host with sealed_exec the
// session certificate instead carries force-command=infrabroker-shim. The signer
// signs {nonce, host, command, expiry} at the per-command preflight it already
// performs (no new hot path); the broker sends that envelope as the SSH channel
// command; sshd hands it to the shim in $SSH_ORIGINAL_COMMAND, and the shim runs
// the inner command only if the envelope verifies against a pinned public key,
// has not expired, and its nonce has not been seen before. A broker that skips
// the preflight therefore holds nothing the host will run — per-command
// authorization that survives broker compromise.
//
// The envelope key is a dedicated Ed25519 keypair, deliberately NOT the SSH CA:
// the AKV CA backend cannot do Ed25519, signing a raw blob is a different
// surface from signing an ssh.Certificate, and the shim should trust only this
// key rather than the whole CA.
//
// Two formats exist (#867). v1 is signed by Ed25519 alone. v2 carries a HYBRID
// signature: Ed25519 and ML-DSA-44 over the same bytes, under their own domain
// prefix, and verifies only if both do, against the two halves of ONE pinned
// key pair. Which format a host accepts is decided by its pinned-key file (see
// ParsePinned), never by the envelope.
package sealed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

// ShimCommand is the shim's name, as it appears in a sealed host's certificate
// force-command. sshd runs that command for every channel on the connection and
// passes the broker's requested command (the envelope) in $SSH_ORIGINAL_COMMAND.
// Use ForceCommand to build the full value: the host name must ride along.
const ShimCommand = "infrabroker-shim"

// validHostName restricts a sealed host's name to a single shell-safe token. The
// name is passed to the shim as argv through the certificate's force-command,
// which sshd runs via the user's shell, so anything else could break the command
// line or splice into it.
var validHostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidHostName reports whether name may be used as a sealed host's name.
func ValidHostName(name string) bool { return validHostName.MatchString(name) }

// ForceCommand renders the force-command a sealed host's certificate carries:
// the shim, plus the host name that shim must enforce. Passing the name through
// the certificate is what makes it trustworthy — sshd hands argv over verbatim
// from the signer-signed cert, so a compromised broker cannot forge it. Without
// it every sealed host would accept an envelope minted for any other sealed host
// (they all pin the same envelope key).
func ForceCommand(host string) (string, error) {
	if !ValidHostName(host) {
		return "", fmt.Errorf("sealed: host name %q is not a shell-safe token; sealed_exec requires [A-Za-z0-9][A-Za-z0-9._-]*", host)
	}
	return ShimCommand + " " + host, nil
}

// DefaultTTL is how long an envelope stays valid. It bounds the replay window
// alongside the shim's nonce cache, and is deliberately short: the envelope is
// minted at the preflight immediately before the broker executes the command.
const DefaultTTL = 30 * time.Second

// MaxTTL caps the validity an envelope may be issued with. A longer window would
// widen the replay surface on a host whose nonce cache is best-effort.
const MaxTTL = 5 * time.Minute

// MaxWireLen is the longest envelope wire form the signer will issue. sshd
// hands the envelope to the shim as the environment string
// "SSH_ORIGINAL_COMMAND=<wire>", and Linux refuses execve with E2BIG when any
// single argv or environment string exceeds MAX_ARG_STRLEN (32 pages = 131072
// bytes, the terminating NUL included). A longer envelope would therefore never
// reach the shim: sshd's exec of the login shell fails and the session gets an
// opaque error. Refusing at signing time turns that into a clear message.
//
// What it means for the command: the wire form is base64url of JSON, so a
// plain-ASCII command of N bytes costs about 4N/3 plus the fixed fields — v1
// adds ~0.3 KiB and v2 ~4.5 KiB (the ML-DSA-44 signature). Both stay well
// above the broker's own 64 KiB command cap (broker.MaxInputLen) for ordinary
// commands; only a command dense in characters JSON must escape can reach this
// limit first (see docs/OPERATIONS.md § 2.2, "Command length").
const MaxWireLen = 131072 - len("SSH_ORIGINAL_COMMAND=") - 1

// ErrEnvelopeTooLarge is returned by Sign and SignV2 when the envelope for a
// command would exceed MaxWireLen.
var ErrEnvelopeTooLarge = errors.New("sealed: command too long for a sealed-exec envelope")

// Envelope format versions. Version1 is the wire default (no "v" field).
const (
	Version1 = 1
	Version2 = 2
)

// domainPrefix separates this signature domain from every other Ed25519
// signature in the system (notably the audit chain), so a blob signed elsewhere
// can never verify as an envelope.
const domainPrefix = "infrabroker-sealed-exec-v1\x00"

// domainPrefixV2 is v2's prefix. Because the version is part of the signed
// bytes, a v2 envelope's Ed25519 signature never verifies as v1 (stripping the
// ML-DSA signature to downgrade it fails) and a v1 signature never verifies as
// v2 (relabelling it fails).
const domainPrefixV2 = "infrabroker-sealed-exec-v2\x00"

// mldsaContext is the FIPS 204 context string of the v2 ML-DSA signature: a
// second, algorithm-native domain separator on top of the prefix.
const mldsaContext = "infrabroker-sealed-exec-v2"

// Envelope is a signer-issued authorization for exactly one command on one
// sealed host, valid until Expiry and intended to be used once (Nonce). Field
// names are short because it travels as the SSH channel command.
//
// Version and MLDSASig are omitted when empty, so a v1 envelope's JSON is
// byte-for-byte what it was before v2 existed.
type Envelope struct {
	Nonce    string `json:"n"`
	Host     string `json:"h"`
	Command  string `json:"c"`
	Expiry   int64  `json:"e"`           // unix seconds
	Sig      []byte `json:"s"`           // Ed25519 over signedBytes
	Version  int    `json:"v,omitempty"` // absent = v1; 2 = hybrid
	MLDSASig []byte `json:"m,omitempty"` // v2 only: ML-DSA-44 over signedBytes
}

// signedBytes is the canonical byte string the signature(s) cover. Every field
// is length-prefixed, which makes the encoding injective: no combination of
// host and command values can collide with a different envelope's bytes. The
// prefix carries the format version.
func (e Envelope) signedBytes() []byte {
	var b bytes.Buffer
	if e.Version == Version2 {
		b.WriteString(domainPrefixV2)
	} else {
		b.WriteString(domainPrefix)
	}
	writeField(&b, e.Nonce)
	writeField(&b, e.Host)
	writeField(&b, e.Command)
	writeField(&b, strconv.FormatInt(e.Expiry, 10))
	return b.Bytes()
}

func writeField(b *bytes.Buffer, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	b.Write(n[:])
	b.WriteString(s)
}

// newEnvelope validates the inputs every format shares and fills in a fresh
// nonce and the expiry.
func newEnvelope(host, command string, ttl time.Duration, now time.Time) (Envelope, error) {
	if host == "" {
		return Envelope{}, errors.New("sealed: empty host")
	}
	if command == "" {
		return Envelope{}, errors.New("sealed: empty command")
	}
	if ttl <= 0 || ttl > MaxTTL {
		return Envelope{}, fmt.Errorf("sealed: ttl must be in (0, %v]", MaxTTL)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, fmt.Errorf("sealed: nonce: %w", err)
	}
	return Envelope{
		Nonce:   hex.EncodeToString(nonce),
		Host:    host,
		Command: command,
		Expiry:  now.Add(ttl).Unix(),
	}, nil
}

// wireForm base64url-encodes the envelope JSON (no spaces or newlines, so it
// survives as an SSH channel command) and enforces MaxWireLen.
func wireForm(js []byte) (string, error) {
	wire := base64.RawURLEncoding.EncodeToString(js)
	if len(wire) > MaxWireLen {
		return "", fmt.Errorf("%w: the envelope would be %d bytes, more than the %d an SSH exec request can hand the shim (Linux MAX_ARG_STRLEN); shorten the command or move its payload into a file",
			ErrEnvelopeTooLarge, len(wire), MaxWireLen)
	}
	return wire, nil
}

// Sign issues a v1 envelope authorising command on host for ttl from now, and
// returns its wire form (base64url of the JSON — no spaces or newlines, so it
// survives as an SSH channel command). command must already carry any elevation
// prefix: the shim, not the broker, is what applies it.
func Sign(key ed25519.PrivateKey, host, command string, ttl time.Duration, now time.Time) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("sealed: invalid envelope private key")
	}
	e, err := newEnvelope(host, command, ttl, now)
	if err != nil {
		return "", err
	}
	e.Sig = ed25519.Sign(key, e.signedBytes())
	js, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return wireForm(js)
}

// SignV2 issues a v2 envelope: the same claims as Sign, signed by BOTH the
// Ed25519 key and the ML-DSA-44 key over the v2 signed bytes. A shim accepts
// it only if both signatures verify against one pinned pair.
//
// The JSON is encoded without HTML escaping (json.Marshal turns each <, > and &
// into six bytes), which v1 must keep for byte compatibility but v2 is free to
// drop: shell commands are full of redirections and &&, and every byte counts
// against MaxWireLen.
func SignV2(edKey ed25519.PrivateKey, mlKey *mldsa.PrivateKey, host, command string, ttl time.Duration, now time.Time) (string, error) {
	if len(edKey) != ed25519.PrivateKeySize {
		return "", errors.New("sealed: invalid envelope private key")
	}
	if mlKey == nil {
		return "", errors.New("sealed: v2 envelope needs an ML-DSA key")
	}
	e, err := newEnvelope(host, command, ttl, now)
	if err != nil {
		return "", err
	}
	e.Version = Version2
	msg := e.signedBytes()
	e.Sig = ed25519.Sign(edKey, msg)
	if e.MLDSASig, err = pqsig.Sign(mlKey, msg, mldsaContext); err != nil {
		return "", fmt.Errorf("sealed: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return "", err
	}
	return wireForm(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// Verify is [VerifyAny] against a single pinned key. It is the single-key form
// kept for callers (and tests) that pin exactly one key.
func Verify(pub ed25519.PublicKey, wire, expectedHost string, now time.Time) (*Envelope, error) {
	return VerifyAny([]ed25519.PublicKey{pub}, wire, expectedHost, now)
}

// VerifyAny is [VerifyPinned] with only v1 keys pinned: it accepts v1
// envelopes signed by ANY of pubs, and refuses every v2 envelope (no pair is
// pinned to check its ML-DSA half against).
//
// Accepting a set rather than a single key is what makes an envelope-key
// ROTATION possible without an outage: a host that pins both the outgoing and
// the incoming key keeps running while the signer is switched over (see the
// runbook in docs/OPERATIONS.md). "Pinned" still means an explicit local list —
// the same trust shape as authorized_keys — not a length-one list. The keys are
// public material (the signer prints one to its log at startup for operators to
// pin), so a disjunction over N of them weakens nothing; the failure is
// deliberately reported without naming which key was tried.
func VerifyAny(pubs []ed25519.PublicKey, wire, expectedHost string, now time.Time) (*Envelope, error) {
	return VerifyPinned(&Pinned{V1: pubs}, wire, expectedHost, now)
}

// VerifyPinned decodes wire, authenticates it against the pinned keys, and
// binds it to expectedHost and to now. It is stateless and therefore cannot
// detect a replay: the caller (the shim) must additionally claim the returned
// Nonce exactly once.
//
//   - A v1 envelope verifies against any v1 key, and only if the host still
//     accepts v1 (p.MinVersion < 2).
//   - A v2 envelope verifies only if its Ed25519 AND its ML-DSA signature both
//     verify against the two halves of the SAME pinned pair. Halves of
//     different pairs never combine.
//
// expectedHost is REQUIRED — an empty value is an error rather than a wildcard.
// Every sealed host pins the same envelope key, so an envelope checked without a
// host binding is a fleet-wide bearer token: one minted for a permissive host
// would execute verbatim on a restrictive one. Making the parameter mandatory is
// what stops a future caller from quietly dropping the check.
func VerifyPinned(p *Pinned, wire, expectedHost string, now time.Time) (*Envelope, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	if expectedHost == "" {
		return nil, errors.New("sealed: no expected host given; refusing to verify an envelope that is not bound to this host")
	}
	js, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(wire))
	if err != nil {
		return nil, fmt.Errorf("sealed: malformed envelope: %w", err)
	}
	var e Envelope
	if err := json.Unmarshal(js, &e); err != nil {
		return nil, fmt.Errorf("sealed: malformed envelope: %w", err)
	}
	// Signature first: nothing else in the envelope is trustworthy until the
	// bytes are authenticated. In particular the host comparison below must NOT
	// be hoisted above this check as an "optimization that skips N verifications"
	// — e.Host is attacker-controlled until some pinned key has verified the bytes.
	if err := p.verifySignature(&e); err != nil {
		return nil, err
	}
	if err := checkClaims(&e, expectedHost, now); err != nil {
		return nil, err
	}
	return &e, nil
}

// verifySignature authenticates e under the format its Version names, refusing
// a format this host does not accept before any key is tried.
func (p *Pinned) verifySignature(e *Envelope) error {
	signed := e.signedBytes()
	switch e.Version {
	case 0: // v1: no "v" field on the wire
		if p.MinVersion >= Version2 {
			return errors.New("sealed: v1 envelope refused: this host requires v2 (hybrid Ed25519 + ML-DSA) envelopes (min-version 2)")
		}
		if len(e.MLDSASig) != 0 {
			return errors.New("sealed: malformed envelope: a v1 envelope carries no ML-DSA signature")
		}
		for _, pub := range p.V1 {
			if ed25519.Verify(pub, signed, e.Sig) {
				return nil
			}
		}
		if len(p.V1) == 0 {
			return errors.New("sealed: v1 envelope refused: no v1 (Ed25519-only) key is pinned on this host")
		}
		return errors.New("sealed: envelope signature does not verify against any pinned key")
	case Version2:
		for _, pair := range p.Pairs {
			// Both halves of ONE pair. Checking "some Ed25519 key verifies" and
			// "some ML-DSA key verifies" separately would let an attacker combine
			// the halves of two different pinned pairs.
			if ed25519.Verify(pair.Ed25519, signed, e.Sig) &&
				pqsig.Verify(pair.MLDSA, signed, e.MLDSASig, mldsaContext) == nil {
				return nil
			}
		}
		if len(p.Pairs) == 0 {
			return errors.New("sealed: v2 envelope refused: no v2 key pair (mldsa44-ed25519) is pinned on this host")
		}
		return errors.New("sealed: envelope signature does not verify against any pinned key pair (both the Ed25519 and the ML-DSA signature must verify)")
	default:
		return fmt.Errorf("sealed: unsupported envelope version %d", e.Version)
	}
}

// checkClaims enforces everything after the signature: host binding, the
// presence of nonce and command, expiry, and the clock-skew ceiling.
func checkClaims(e *Envelope, expectedHost string, now time.Time) error {
	// Host binding. The signer authorises a command on ONE host, but every sealed
	// host pins the same envelope key, so this comparison is the only thing that
	// stops an envelope minted for a permissive host from executing verbatim on a
	// restrictive one — the signature alone would happily verify there.
	if e.Host != expectedHost {
		return fmt.Errorf("sealed: envelope is bound to host %q, not %q", e.Host, expectedHost)
	}
	if e.Nonce == "" {
		return errors.New("sealed: envelope carries no nonce")
	}
	if e.Command == "" {
		return errors.New("sealed: envelope carries no command")
	}
	if now.Unix() > e.Expiry {
		return fmt.Errorf("sealed: envelope expired at %s",
			time.Unix(e.Expiry, 0).UTC().Format(time.RFC3339))
	}
	// Bound the window against clock skew: Sign refuses a ttl beyond MaxTTL, so an
	// envelope claiming validity further ahead than that means this host's clock is
	// behind the signer's (or the expiry is nonsense). Accepting it would stretch
	// the replay window far past the 30s the design assumes — and past what the
	// shim's nonce sweep is sized for.
	if e.Expiry-now.Unix() > int64(MaxTTL/time.Second) {
		return fmt.Errorf("sealed: envelope expiry is more than %v in the future; check clock sync between signer and host", MaxTTL)
	}
	return nil
}

// KeyFromSeed builds the envelope private key from a raw seed file's bytes,
// mirroring how the audit chain key is loaded (a 32-byte seed on disk).
func KeyFromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) < ed25519.SeedSize {
		return nil, fmt.Errorf("sealed: envelope key seed must be at least %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), nil
}
