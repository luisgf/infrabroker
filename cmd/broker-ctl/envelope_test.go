package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/sealed"
)

// TestEnvelopePubkeyLine: the line broker-ctl prints is exactly what the
// shim's parser pins, and with both seeds it is a pair that verifies the v2
// envelopes the signer mints from the same seeds.
func TestEnvelopePubkeyLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	edSeed, mlSeed := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	edPath, mlPath := filepath.Join(dir, "envelope.seed"), filepath.Join(dir, "envelope-mldsa.seed")
	for p, b := range map[string][]byte{edPath: edSeed, mlPath: mlSeed} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	v1, err := envelopePubkeyLine(edPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if keys, err := sealed.ParsePublicKeys(v1); err != nil || len(keys) != 1 {
		t.Errorf("the v1 line must parse as one key: %v", err)
	}

	pairLine, err := envelopePubkeyLine(edPath, mlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pairLine, sealed.PairTag+" ") {
		t.Fatalf("with --mldsa-seed the line must be a pair, got %.40q", pairLine)
	}
	pinned, err := sealed.ParsePinned(pairLine)
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := sealed.KeyFromSeed(edSeed)
	ml, _ := pqsig.KeyFromSeed(mlSeed)
	now := time.Now()
	wire, err := sealed.SignV2(ed, ml, "web01", "uptime", sealed.DefaultTTL, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealed.VerifyPinned(pinned, wire, "web01", now); err != nil {
		t.Errorf("the printed pair must verify the signer's v2 envelopes: %v", err)
	}

	if _, err := envelopePubkeyLine(edPath, filepath.Join(dir, "absent")); err == nil {
		t.Error("a missing ML-DSA seed must be an error")
	}
	if _, err := envelopePubkeyLine(edPath, edPath+"x"); err == nil {
		t.Error("an unreadable ML-DSA seed must be an error")
	}
}
