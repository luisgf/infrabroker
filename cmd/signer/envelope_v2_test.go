package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/signer"
)

func writeSeed(t *testing.T, dir, name string, b byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAttachEnvelopeKeyV2: the load-time rules for the v2 key (#867). A host
// set to envelope_version 2 needs envelope_mldsa_key, the ML-DSA key needs the
// Ed25519 one (v2 is signed by both), and a bad seed is a load error.
func TestAttachEnvelopeKeyV2(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ed := writeSeed(t, dir, "envelope.seed", 1)
	ml := writeSeed(t, dir, "envelope-mldsa.seed", 2)
	long := filepath.Join(dir, "long.seed")
	if err := os.WriteFile(long, bytes.Repeat([]byte{3}, 33), 0o600); err != nil {
		t.Fatal(err)
	}
	v1Hosts := signer.PolicyTable{"web01": {Addr: "a:22", User: "u", SealedExec: true}}
	v2Hosts := signer.PolicyTable{"web01": {Addr: "a:22", User: "u", SealedExec: true, EnvelopeVersion: 2}}

	cases := map[string]struct {
		cfg     Config
		wantErr string
	}{
		"v1 host, no ML-DSA key":        {Config{Hosts: v1Hosts, EnvelopeKey: ed}, ""},
		"v1 host, ML-DSA key too":       {Config{Hosts: v1Hosts, EnvelopeKey: ed, EnvelopeMLDSAKey: ml}, ""},
		"v2 host, both keys":            {Config{Hosts: v2Hosts, EnvelopeKey: ed, EnvelopeMLDSAKey: ml}, ""},
		"v2 host, no ML-DSA key":        {Config{Hosts: v2Hosts, EnvelopeKey: ed}, "envelope_mldsa_key is not configured"},
		"ML-DSA key without Ed25519":    {Config{EnvelopeMLDSAKey: ml}, "without envelope_key"},
		"ML-DSA seed of the wrong size": {Config{Hosts: v2Hosts, EnvelopeKey: ed, EnvelopeMLDSAKey: long}, "exactly 32 bytes"},
		"ML-DSA seed missing":           {Config{Hosts: v2Hosts, EnvelopeKey: ed, EnvelopeMLDSAKey: filepath.Join(dir, "absent")}, "reading envelope ML-DSA key"},
	}
	for name, tc := range cases {
		local := signer.NewLocal(nil, tc.cfg.Hosts, time.Minute)
		err := attachEnvelopeKey(local, &tc.cfg)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error: %v", name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: want an error containing %q, got %v", name, tc.wantErr, err)
		}
	}
}
