package sealed

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

// TestParsePinnedV2Formats: the pinned-key file in each state of a v1 → v2
// migration parses to what the shim must enforce.
func TestParsePinnedV2Formats(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	v1Line := PublicKeyString(pub(ed))
	pairLine := PairString(pub(ed), ml.PublicKey())

	cases := map[string]struct {
		file              string
		v1, pairs, minVer int
		acceptsV1         bool
	}{
		"v1 only (every file before v2)": {v1Line + "\n", 1, 0, 0, true},
		"migration: v1 key + pair":       {"# v1\n" + v1Line + "\n# v2\n" + pairLine + "\n", 1, 1, 0, true},
		"pair only":                      {pairLine + "\n", 0, 1, 0, false},
		"pair + min-version 2":           {"min-version 2\n" + pairLine + "\n", 0, 1, 2, false},
		"explicit min-version 1":         {"min-version 1\n" + v1Line + "\n" + pairLine, 1, 1, 1, true},
		"extra spaces around the pair":   {"  " + PairTag + "   " + strings.Fields(pairLine)[1] + "  \n", 0, 1, 0, false},
	}
	for name, tc := range cases {
		p, err := ParsePinned(tc.file)
		if err != nil {
			t.Errorf("%s: ParsePinned: %v", name, err)
			continue
		}
		if len(p.V1) != tc.v1 || len(p.Pairs) != tc.pairs || p.MinVersion != tc.minVer || p.AcceptsV1() != tc.acceptsV1 {
			t.Errorf("%s: got v1=%d pairs=%d min=%d acceptsV1=%v", name, len(p.V1), len(p.Pairs), p.MinVersion, p.AcceptsV1())
		}
	}
	p, err := ParsePinned(pairLine)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Pairs[0].Ed25519.Equal(pub(ed)) || !p.Pairs[0].MLDSA.Equal(ml.PublicKey()) {
		t.Error("a pair must survive the PairString / ParsePinned round trip")
	}
}

// TestParsePinnedFailsClosedOnV2Entries: the fail-closed rule extends to every
// new line type.
func TestParsePinnedFailsClosedOnV2Entries(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	v1Line := PublicKeyString(pub(ed))
	pairLine := PairString(pub(ed), ml.PublicKey())
	blob := strings.Fields(pairLine)[1]
	raw, _ := base64.StdEncoding.DecodeString(blob)
	b64 := base64.StdEncoding.EncodeToString

	for name, file := range map[string]string{
		"pair tag, no blob":           PairTag + "\n",
		"pair, two blobs":             pairLine + " " + blob + "\n",
		"pair, unknown tag":           "mldsa65-ed25519 " + blob + "\n",
		"pair, bad base64":            PairTag + " not-base64!!\n",
		"pair, ed25519 half only":     PairTag + " " + b64(raw[:32]) + "\n",
		"pair, ml-dsa half only":      PairTag + " " + b64(raw[32:]) + "\n",
		"pair, one byte short":        PairTag + " " + b64(raw[:len(raw)-1]) + "\n",
		"pair, one byte long":         PairTag + " " + b64(append(append([]byte{}, raw...), 0)) + "\n",
		"halves as two v1-ish lines":  b64(raw[:32]) + "\n" + b64(raw[32:]) + "\n",
		"good pair then broken pair":  pairLine + "\n" + PairTag + " AAAA\n",
		"min-version 2 with v1 key":   "min-version 2\n" + v1Line + "\n" + pairLine + "\n",
		"min-version 2, no key":       "min-version 2\n",
		"min-version 3":               "min-version 3\n" + pairLine + "\n",
		"min-version, no value":       "min-version\n" + pairLine + "\n",
		"min-version twice":           "min-version 2\nmin-version 2\n" + pairLine + "\n",
		"min-version, two values":     "min-version 2 2\n" + pairLine + "\n",
		"unknown directive":           "require-v2\n" + pairLine + "\n",
		"v1 key with trailing tokens": v1Line + " extra\n",
	} {
		if p, err := ParsePinned(file); err == nil {
			t.Errorf("%s: ParsePinned must fail closed, got %+v", name, p)
		}
	}
	// The error names the line, as for v1 files.
	if _, err := ParsePinned(v1Line + "\n" + PairTag + " AAAA\n"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error must name the offending line, got %v", err)
	}
}

// TestParsePublicKeysRefusesV2File: the v1-only parser must not silently drop
// the pairs (or the directive) of a v2 file and hand back the v1 keys alone.
func TestParsePublicKeysRefusesV2File(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	for name, file := range map[string]string{
		"pair":       PairString(pub(ed), ml.PublicKey()),
		"v1 + pair":  PublicKeyString(pub(ed)) + "\n" + PairString(pub(ed), ml.PublicKey()),
		"min-ver 1":  "min-version 1\n" + PublicKeyString(pub(ed)),
		"min-ver 2":  "min-version 2\n" + PairString(pub(ed), ml.PublicKey()),
		"nonsense 2": "min-version 2\n" + PublicKeyString(pub(ed)),
	} {
		if keys, err := ParsePublicKeys(file); err == nil {
			t.Errorf("%s: ParsePublicKeys must refuse a v2 file, got %d keys", name, len(keys))
		}
	}
	if keys, err := ParsePublicKeys(PublicKeyString(pub(ed))); err != nil || len(keys) != 1 {
		t.Errorf("a v1 file must still parse: %v", err)
	}
}

// TestPinnedV1KeyNeverVerifiesV2: a v1 line is not half a pair. A host that
// pins only the Ed25519 key refuses v2 envelopes signed by it.
func TestPinnedV1KeyNeverVerifiesV2(t *testing.T) {
	t.Parallel()
	ed, ml := testKey(t, 1), testMLKey(t, 1)
	p, err := ParsePinned(PublicKeyString(pub(ed)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinned(p, signV2(t, ed, ml, "web01", "uptime"), "web01", v2Now); err == nil {
		t.Error("a v2 envelope must not verify against a v1 key alone")
	}
	if _, err := VerifyAny([]ed25519.PublicKey{pub(ed)}, signV2(t, ed, ml, "web01", "uptime"), "web01", v2Now); err == nil {
		t.Error("VerifyAny (v1 keys only) must refuse v2 envelopes")
	}
}
