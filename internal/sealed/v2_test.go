package sealed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

var v2Now = time.Unix(1_700_000_000, 0)

func testMLKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{b}, pqsig.SeedSize))
	if err != nil {
		t.Fatalf("pqsig.KeyFromSeed: %v", err)
	}
	return k
}

func pair(ed ed25519.PrivateKey, ml *mldsa.PrivateKey) PinnedPair {
	return PinnedPair{Ed25519: pub(ed), MLDSA: ml.PublicKey()}
}

func signV2(t *testing.T, ed ed25519.PrivateKey, ml *mldsa.PrivateKey, host, cmd string) string {
	t.Helper()
	wire, err := SignV2(ed, ml, host, cmd, DefaultTTL, v2Now)
	if err != nil {
		t.Fatalf("SignV2: %v", err)
	}
	return wire
}

func decode(t *testing.T, wire string) Envelope {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(wire)
	if err != nil {
		t.Fatal(err)
	}
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func encode(t *testing.T, e Envelope) string {
	t.Helper()
	js, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(js)
}

// TestSignV2VerifyRoundTrip: a v2 envelope verifies against its pinned pair and
// carries back exactly what it authorised.
func TestSignV2VerifyRoundTrip(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	cmd := "sudo -n systemctl restart nginx && echo '<ok>' > /tmp/x"
	wire := signV2(t, ed, ml, "web01", cmd)
	if strings.ContainsAny(wire, " \n\r\t") {
		t.Errorf("the wire form travels as an SSH command and must have no whitespace: %q", wire)
	}
	e, err := VerifyPinned(&Pinned{Pairs: []PinnedPair{pair(ed, ml)}}, wire, "web01", v2Now)
	if err != nil {
		t.Fatalf("VerifyPinned: %v", err)
	}
	if e.Version != Version2 || e.Host != "web01" || e.Command != cmd || e.Nonce == "" {
		t.Errorf("envelope = %+v", e)
	}
	if len(e.MLDSASig) != pqsig.SignatureSize || len(e.Sig) != ed25519.SignatureSize {
		t.Errorf("signature sizes: ed25519 %d, ml-dsa %d", len(e.Sig), len(e.MLDSASig))
	}
}

// goldenV1 was produced by the pre-v2 Sign (origin/main before #867) with seed
// 0x01×32, host web01, the command below and now = 1_700_000_000. It pins the
// v1 format byte for byte: hosts running an old shim must keep receiving
// exactly this shape.
const goldenV1 = "eyJuIjoiNTdmMTAxOWE2ODIxZWRhMWYxZDkzMmJmY2Q3MjkxNWQiLCJoIjoid2ViMDEiLCJjIjoic3VkbyAtbiBzeXN0ZW1jdGwgcmVzdGFydCBuZ2lueCBcdTAwMjZcdTAwMjYgZWNobyBcdTAwM2Nva1x1MDAzZSIsImUiOjE3MDAwMDAwMzAsInMiOiJ4S2VOMVB3WEE2Zi9kODA1OUxSQ0hGVTR4eVhsQUc1emg4NC9kR2pxZ1Z0L2RsaXo0ZTNwOVF4SWdTdXBOdUliZnBueHJPNDh2R2JFczF1RFBPbUJBdz09In0"

// TestV1FormatUnchanged: a v1 envelope minted before v2 existed still
// verifies, and today's encoder reproduces its JSON exactly (no "v", no "m").
func TestV1FormatUnchanged(t *testing.T) {
	t.Parallel()
	k := testKey(t, 1)
	e, err := Verify(pub(k), goldenV1, "web01", v2Now)
	if err != nil {
		t.Fatalf("the pre-v2 envelope must still verify: %v", err)
	}
	if e.Command != "sudo -n systemctl restart nginx && echo <ok>" {
		t.Errorf("command = %q", e.Command)
	}
	if got := encode(t, *e); got != goldenV1 {
		t.Errorf("v1 encoding drifted:\n got %s\nwant %s", got, goldenV1)
	}
	// And a freshly minted v1 envelope has the same shape.
	wire, err := Sign(k, "web01", "uptime", DefaultTTL, v2Now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(wire)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"v", "m"} {
		if _, ok := fields[f]; ok {
			t.Errorf("a v1 envelope must not carry %q", f)
		}
	}
}

// TestMigrationAcceptsBoth: a host pinning its v1 key and the pair (the
// migration window) runs both formats.
func TestMigrationAcceptsBoth(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	p := &Pinned{V1: []ed25519.PublicKey{pub(ed)}, Pairs: []PinnedPair{pair(ed, ml)}}
	if !p.AcceptsV1() {
		t.Fatal("a host pinning a v1 key without min-version 2 accepts v1")
	}
	v1, err := Sign(ed, "web01", "uptime", DefaultTTL, v2Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinned(p, v1, "web01", v2Now); err != nil {
		t.Errorf("v1 during migration: %v", err)
	}
	if _, err := VerifyPinned(p, signV2(t, ed, ml, "web01", "uptime"), "web01", v2Now); err != nil {
		t.Errorf("v2 during migration: %v", err)
	}
}

// TestRequireV2RefusesValidV1 is the downgrade property: on a host that
// requires v2, a v1 envelope whose Ed25519 signature is perfectly valid (the
// key is the Ed25519 half of the pinned pair, and even pinned as a v1 key) must
// be refused. A quantum forger of Ed25519 could mint exactly that envelope.
func TestRequireV2RefusesValidV1(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	v1, err := Sign(ed, "web01", "uptime", DefaultTTL, v2Now)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]*Pinned{
		"pair only, no directive":   {Pairs: []PinnedPair{pair(ed, ml)}},
		"pair only, min-version 2":  {Pairs: []PinnedPair{pair(ed, ml)}, MinVersion: 2},
		"v1 key too, min-version 2": {V1: []ed25519.PublicKey{pub(ed)}, Pairs: []PinnedPair{pair(ed, ml)}, MinVersion: 2},
	} {
		if p.AcceptsV1() {
			t.Errorf("%s: AcceptsV1 must be false", name)
		}
		if _, err := VerifyPinned(p, v1, "web01", v2Now); err == nil {
			t.Errorf("%s: a v1 envelope must be refused", name)
		}
	}
}

// TestV2RequiresBothSignatures: one valid signature out of two is a refusal,
// whichever half is the broken one.
func TestV2RequiresBothSignatures(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	p := &Pinned{Pairs: []PinnedPair{pair(ed, ml)}}
	good := decode(t, signV2(t, ed, ml, "web01", "uptime"))

	flip := func(b []byte) []byte {
		c := append([]byte{}, b...)
		c[len(c)/2] ^= 0x01
		return c
	}
	otherML := decode(t, signV2(t, ed, testMLKey(t, 2), "web01", "uptime"))
	otherEd := decode(t, signV2(t, testKey(t, 2), ml, "web01", "uptime"))
	cases := map[string]func(*Envelope){
		"ed25519 corrupted": func(e *Envelope) { e.Sig = flip(e.Sig) },
		"ml-dsa corrupted":  func(e *Envelope) { e.MLDSASig = flip(e.MLDSASig) },
		"ml-dsa missing":    func(e *Envelope) { e.MLDSASig = nil },
		"ml-dsa truncated":  func(e *Envelope) { e.MLDSASig = e.MLDSASig[:100] },
		"ml-dsa oversized":  func(e *Envelope) { e.MLDSASig = append(append([]byte{}, e.MLDSASig...), 0) },
		"ed25519 missing":   func(e *Envelope) { e.Sig = nil },
		"ml-dsa from unpinned key": func(e *Envelope) {
			e.Nonce, e.Expiry, e.Sig, e.MLDSASig = otherML.Nonce, otherML.Expiry, otherML.Sig, otherML.MLDSASig
		},
		"ed25519 from unpinned key": func(e *Envelope) {
			e.Nonce, e.Expiry, e.Sig, e.MLDSASig = otherEd.Nonce, otherEd.Expiry, otherEd.Sig, otherEd.MLDSASig
		},
		"tampered command":           func(e *Envelope) { e.Command = "rm -rf /" },
		"tampered host":              func(e *Envelope) { e.Host = "db01" },
		"tampered expiry":            func(e *Envelope) { e.Expiry += 60 },
		"tampered nonce":             func(e *Envelope) { e.Nonce = "00000000000000000000000000000000" },
		"unsupported version 3":      func(e *Envelope) { e.Version = 3 },
		"explicit version 1 (not 0)": func(e *Envelope) { e.Version = 1 },
	}
	for name, mutate := range cases {
		e := good
		mutate(&e)
		if _, err := VerifyPinned(p, encode(t, e), "web01", v2Now); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if _, err := VerifyPinned(p, encode(t, good), "web01", v2Now); err != nil {
		t.Errorf("the untouched envelope must verify: %v", err)
	}
}

// TestV2NoMixAndMatch: with two pairs pinned, an envelope whose Ed25519
// signature comes from one pair and whose ML-DSA signature comes from the
// other is refused. Both signatures verify against SOME pinned key, which is
// exactly what a per-algorithm "any key" check would accept.
func TestV2NoMixAndMatch(t *testing.T) {
	t.Parallel()
	ed1, ml1 := testKey(t, 1), testMLKey(t, 1)
	ed2, ml2 := testKey(t, 2), testMLKey(t, 2)
	file := PairString(pub(ed1), ml1.PublicKey()) + "\n" + PairString(pub(ed2), ml2.PublicKey()) + "\n"
	p, err := ParsePinned(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string]struct {
		ed ed25519.PrivateKey
		ml *mldsa.PrivateKey
		ok bool
	}{
		"pair 1":               {ed1, ml1, true},
		"pair 2":               {ed2, ml2, true},
		"ed25519 1 + ml-dsa 2": {ed1, ml2, false},
		"ed25519 2 + ml-dsa 1": {ed2, ml1, false},
		"ed25519 1 + unpinned": {ed1, testMLKey(t, 3), false},
		"unpinned + ml-dsa 1":  {testKey(t, 3), ml1, false},
		"unpinned + unpinned":  {testKey(t, 3), testMLKey(t, 3), false},
	} {
		_, err := VerifyPinned(p, signV2(t, keys.ed, keys.ml, "web01", "uptime"), "web01", v2Now)
		if keys.ok && err != nil {
			t.Errorf("%s: must verify: %v", name, err)
		}
		if !keys.ok && err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

// TestVersionIsBoundIntoSignature: an envelope cannot be moved between formats.
// Stripping a v2 envelope down to v1 leaves an Ed25519 signature over the v2
// bytes, which no v1 key accepts; relabelling a v1 envelope as v2 (even with a
// genuine ML-DSA signature added) leaves an Ed25519 signature over the v1
// bytes, which no pair accepts.
func TestVersionIsBoundIntoSignature(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	both := &Pinned{V1: []ed25519.PublicKey{pub(ed)}, Pairs: []PinnedPair{pair(ed, ml)}}

	down := decode(t, signV2(t, ed, ml, "web01", "uptime"))
	down.Version, down.MLDSASig = 0, nil
	if _, err := VerifyPinned(both, encode(t, down), "web01", v2Now); err == nil {
		t.Error("a v2 envelope stripped to v1 must not verify as v1")
	}

	v1, err := Sign(ed, "web01", "uptime", DefaultTTL, v2Now)
	if err != nil {
		t.Fatal(err)
	}
	up := decode(t, v1)
	up.Version = Version2
	if up.MLDSASig, err = pqsig.Sign(ml, up.signedBytes(), mldsaContext); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinned(both, encode(t, up), "web01", v2Now); err == nil {
		t.Error("a v1 envelope relabelled as v2 must not verify, even with a genuine ML-DSA signature added")
	}

	// A v1 envelope carrying an "m" field is malformed, not "v1 plus extras".
	extra := decode(t, v1)
	extra.MLDSASig = []byte{1, 2, 3}
	if _, err := VerifyPinned(both, encode(t, extra), "web01", v2Now); err == nil {
		t.Error("a v1 envelope with an ML-DSA signature attached must be refused")
	}
}

// TestV2KeepsPostSignatureInvariants: host binding, expiry and the clock-skew
// ceiling apply to v2 exactly as to v1.
func TestV2KeepsPostSignatureInvariants(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	p := &Pinned{Pairs: []PinnedPair{pair(ed, ml)}}
	wire := signV2(t, ed, ml, "web01", "uptime")
	if _, err := VerifyPinned(p, wire, "", v2Now); err == nil || !strings.Contains(err.Error(), "no expected host") {
		t.Errorf("an empty expectedHost must fail with its own error, got %v", err)
	}
	if _, err := VerifyPinned(p, wire, "db01", v2Now); err == nil {
		t.Error("cross-host replay must be refused for v2")
	}
	if _, err := VerifyPinned(p, wire, "web01", v2Now.Add(DefaultTTL+time.Second)); err == nil {
		t.Error("an expired v2 envelope must be refused")
	}
	if _, err := VerifyPinned(p, wire, "web01", v2Now.Add(-2*MaxTTL)); err == nil {
		t.Error("a far-future expiry must be refused for v2")
	}
	// Unpinned AND for the wrong host: the signature is what fails.
	foreign := signV2(t, testKey(t, 9), testMLKey(t, 9), "other", "uptime")
	if _, err := VerifyPinned(p, foreign, "web01", v2Now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("signature must be checked before the host binding; got %v", err)
	}
}

// TestVerifyPinnedRefusesMalformedKeysWithoutPanicking: a pinned set built by
// hand (not through ParsePinned) with a bad element is a refusal, not a panic.
func TestVerifyPinnedRefusesMalformedKeysWithoutPanicking(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	wire := signV2(t, ed, ml, "web01", "uptime")
	for name, p := range map[string]*Pinned{
		"nil set":          nil,
		"empty set":        {},
		"short ed25519":    {Pairs: []PinnedPair{{Ed25519: ed25519.PublicKey{1, 2}, MLDSA: ml.PublicKey()}}},
		"nil ml-dsa":       {Pairs: []PinnedPair{{Ed25519: pub(ed)}}},
		"short v1 key":     {V1: []ed25519.PublicKey{{1}}, Pairs: []PinnedPair{pair(ed, ml)}},
		"zero ml-dsa key":  {Pairs: []PinnedPair{{Ed25519: pub(ed), MLDSA: &mldsa.PublicKey{}}}},
		"only min-version": {MinVersion: 2},
	} {
		if _, err := VerifyPinned(p, wire, "web01", v2Now); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

func TestSignV2RejectsBadInput(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	if _, err := SignV2(ed, nil, "web01", "uptime", DefaultTTL, v2Now); err == nil {
		t.Error("a missing ML-DSA key must be refused")
	}
	if _, err := SignV2(ed25519.PrivateKey{1}, ml, "web01", "uptime", DefaultTTL, v2Now); err == nil {
		t.Error("a malformed Ed25519 key must be refused")
	}
	if _, err := SignV2(ed, ml, "", "uptime", DefaultTTL, v2Now); err == nil {
		t.Error("an empty host must be refused")
	}
	if _, err := SignV2(ed, ml, "web01", "", DefaultTTL, v2Now); err == nil {
		t.Error("an empty command must be refused")
	}
	if _, err := SignV2(ed, ml, "web01", "uptime", MaxTTL+time.Second, v2Now); err == nil {
		t.Error("a ttl beyond MaxTTL must be refused")
	}
}

// maxFittingCommand finds, by bisection, the longest command made of c that
// sign still accepts.
func maxFittingCommand(t *testing.T, c string, sign func(cmd string) error) int {
	t.Helper()
	lo, hi := 1, MaxWireLen
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if sign(strings.Repeat(c, mid)) == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

// TestEnvelopeSizeLimit pins the size budget (#867): the longest command each
// format can carry within MaxWireLen, for a plain command and for the worst
// case of a command made only of characters JSON must escape. A plain command
// as long as the broker accepts (64 KiB, broker.MaxInputLen — checked against
// the real constant in internal/broker) fits in both formats; the numbers are
// the ones documented in docs/OPERATIONS.md § 2.2.
func TestEnvelopeSizeLimit(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	host := strings.Repeat("h", 64) // the longest name ValidHostName admits
	v1 := func(cmd string) error { _, err := Sign(ed, host, cmd, DefaultTTL, v2Now); return err }
	v2 := func(cmd string) error { _, err := SignV2(ed, ml, host, cmd, DefaultTTL, v2Now); return err }

	plainV1, plainV2 := maxFittingCommand(t, "a", v1), maxFittingCommand(t, "a", v2)
	// v1 escapes < > & as < (6 bytes); v2 does not.
	htmlV1, htmlV2 := maxFittingCommand(t, "<", v1), maxFittingCommand(t, "<", v2)
	// A control character costs 6 bytes in both.
	ctlV1, ctlV2 := maxFittingCommand(t, "\x01", v1), maxFittingCommand(t, "\x01", v2)
	t.Logf("MaxWireLen %d; longest command: plain v1 %d / v2 %d; '<' v1 %d / v2 %d; control char v1 %d / v2 %d",
		MaxWireLen, plainV1, plainV2, htmlV1, htmlV2, ctlV1, ctlV2)

	const brokerMaxCommand = 64 * 1024
	if plainV2 < brokerMaxCommand+1024 {
		t.Errorf("a plain %d-byte command (plus an elevation prefix) must fit a v2 envelope; v2 fits only %d", brokerMaxCommand, plainV2)
	}
	if plainV1-plainV2 > 5000 {
		t.Errorf("v2 costs %d bytes of command length over v1; the documented overhead is under 5000", plainV1-plainV2)
	}
	if htmlV2 < plainV2-16 {
		t.Errorf("v2 must not HTML-escape: '<' should cost one byte (fits %d, plain %d)", htmlV2, plainV2)
	}

	// Over the limit: the dedicated error, not an opaque failure at the host.
	tooLong := strings.Repeat("a", plainV2+1)
	if err := v2(tooLong); !errors.Is(err, ErrEnvelopeTooLarge) {
		t.Errorf("an over-long v2 command must fail with ErrEnvelopeTooLarge, got %v", err)
	}
	if err := v1(strings.Repeat("a", plainV1+1)); !errors.Is(err, ErrEnvelopeTooLarge) {
		t.Errorf("an over-long v1 command must fail with ErrEnvelopeTooLarge, got %v", err)
	}
	wire, err := SignV2(ed, ml, host, strings.Repeat("a", plainV2), DefaultTTL, v2Now)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) > MaxWireLen {
		t.Errorf("wire is %d bytes, over MaxWireLen %d", len(wire), MaxWireLen)
	}
	if _, err := VerifyPinned(&Pinned{Pairs: []PinnedPair{pair(ed, ml)}}, wire, host, v2Now); err != nil {
		t.Errorf("the largest v2 envelope must verify: %v", err)
	}
}
