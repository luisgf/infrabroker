package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/sealed"
)

func mlKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{b}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pairLine(ed ed25519.PrivateKey, ml *mldsa.PrivateKey) string {
	return sealed.PairString(ed.Public().(ed25519.PublicKey), ml.PublicKey())
}

func v1Line(ed ed25519.PrivateKey) string {
	return sealed.PublicKeyString(ed.Public().(ed25519.PublicKey))
}

// pinnedFile writes envelope.pub with the given lines and returns its path and
// a fresh nonce directory.
func pinnedFile(t *testing.T, lines ...string) (pubPath, nonceDir string) {
	t.Helper()
	dir := t.TempDir()
	pubPath = filepath.Join(dir, "envelope.pub")
	if err := os.WriteFile(pubPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return pubPath, filepath.Join(dir, "nonces")
}

// TestAuthorizeV2MigrationStates walks a host through the v1 → v2 migration
// with the real pinned-file parser: which envelopes run in each state.
func TestAuthorizeV2MigrationStates(t *testing.T) {
	t.Parallel()
	ed, ml := rotationKey(t, 1), mlKey(t, 1)
	now := time.Unix(1_700_000_000, 0)

	states := map[string]struct {
		lines        []string
		v1ok, v2ok   bool
		refusalMatch string // for the v1 refusal, when it is refused
	}{
		// An existing host after the shim upgrade, file untouched.
		"v1 file (upgrade, no config change)": {[]string{v1Line(ed)}, true, false, ""},
		// Migration window: both formats run.
		"v1 key + pair": {[]string{v1Line(ed), pairLine(ed, ml)}, true, true, ""},
		// The pair's Ed25519 half is the v1 key, yet v1 is refused: a pair
		// never verifies v1.
		"pair only":            {[]string{pairLine(ed, ml)}, false, true, "no v1"},
		"min-version 2 + pair": {[]string{"min-version 2", pairLine(ed, ml)}, false, true, "requires v2"},
	}
	for name, st := range states {
		pubPath, nonceDir := pinnedFile(t, st.lines...)
		v1, err := sealed.Sign(ed, "web01", "uptime", sealed.DefaultTTL, now)
		if err != nil {
			t.Fatal(err)
		}
		v2, err := sealed.SignV2(ed, ml, "web01", "uptime", sealed.DefaultTTL, now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = authorize(pubPath, nonceDir, "web01", v1, now)
		if st.v1ok != (err == nil) {
			t.Errorf("%s: v1 accepted=%v, want %v (err %v)", name, err == nil, st.v1ok, err)
		}
		if err != nil && st.refusalMatch != "" && !strings.Contains(err.Error(), st.refusalMatch) {
			t.Errorf("%s: v1 refusal should say %q, got %q", name, st.refusalMatch, err)
		}
		if _, err := authorize(pubPath, nonceDir, "web01", v2, now); st.v2ok != (err == nil) {
			t.Errorf("%s: v2 accepted=%v, want %v (err %v)", name, err == nil, st.v2ok, err)
		}
	}
}

// TestAuthorizeV2FailsClosed: the v2 refusal paths end to end — one signature
// out of two, halves of two pinned pairs, a replay, and a pinned file that
// contradicts itself.
func TestAuthorizeV2FailsClosed(t *testing.T) {
	t.Parallel()
	ed1, ml1 := rotationKey(t, 1), mlKey(t, 1)
	ed2, ml2 := rotationKey(t, 2), mlKey(t, 2)
	now := time.Unix(1_700_000_000, 0)
	pubPath, nonceDir := pinnedFile(t, "min-version 2", pairLine(ed1, ml1), pairLine(ed2, ml2))

	sign := func(ed ed25519.PrivateKey, ml *mldsa.PrivateKey) string {
		w, err := sealed.SignV2(ed, ml, "web01", "uptime", sealed.DefaultTTL, now)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	for name, wire := range map[string]string{
		"ed25519 of pair 1 + ml-dsa of pair 2": sign(ed1, ml2),
		"ed25519 of pair 2 + ml-dsa of pair 1": sign(ed2, ml1),
		"ml-dsa from an unpinned key":          sign(ed1, mlKey(t, 9)),
		"ed25519 from an unpinned key":         sign(rotationKey(t, 9), ml1),
	} {
		if _, err := authorize(pubPath, nonceDir, "web01", wire, now); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}

	good := sign(ed2, ml2)
	if _, err := authorize(pubPath, nonceDir, "web01", good, now); err != nil {
		t.Fatalf("a matching pair must run: %v", err)
	}
	if _, err := authorize(pubPath, nonceDir, "web01", good, now); err == nil {
		t.Error("a replayed v2 envelope must be refused")
	}

	// min-version 2 next to a v1 key: the file contradicts itself and the
	// host refuses everything until it is fixed.
	badPath, badNonces := pinnedFile(t, "min-version 2", v1Line(ed1), pairLine(ed1, ml1))
	if _, err := authorize(badPath, badNonces, "web01", sign(ed1, ml1), now); err == nil {
		t.Error("a contradictory pinned file must fail closed")
	}
}

// TestMaxWireLenIsTheExecveLimit checks the platform limit MaxWireLen is
// derived from, on the platform that sets it: an environment string
// "SSH_ORIGINAL_COMMAND=<MaxWireLen bytes>" — what sshd hands the shim — still
// execs, and one byte more is refused with E2BIG (Linux MAX_ARG_STRLEN).
func TestMaxWireLenIsTheExecveLimit(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("MAX_ARG_STRLEN is a Linux limit")
	}
	run := func(n int) error {
		cmd := exec.Command("/bin/sh", "-c", "exit 0")
		cmd.Env = []string{"SSH_ORIGINAL_COMMAND=" + strings.Repeat("a", n)}
		return cmd.Run()
	}
	if err := run(sealed.MaxWireLen); err != nil {
		t.Fatalf("an envelope of exactly MaxWireLen (%d) bytes must survive execve: %v", sealed.MaxWireLen, err)
	}
	if err := run(sealed.MaxWireLen + 1); !errors.Is(err, syscall.E2BIG) {
		t.Errorf("one byte over MaxWireLen must hit E2BIG, got %v — MaxWireLen no longer matches the kernel limit", err)
	}
}
