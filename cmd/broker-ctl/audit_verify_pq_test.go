package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/audit"
	"github.com/luisgf/infrabroker/internal/pqsig"
)

const verifyHelperEnv = "BROKERCTL_AUDIT_VERIFY_HELPER"

// TestAuditVerifyHelperProcess is the child side of runVerifySubprocess:
// cmdAuditVerify reports failures through os.Exit.
func TestAuditVerifyHelperProcess(t *testing.T) {
	if os.Getenv(verifyHelperEnv) != "1" {
		t.Skip("helper process for runVerifySubprocess")
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	cmdAuditVerify(args)
	os.Exit(0)
}

func runVerifySubprocess(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestAuditVerifyHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), verifyHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &ee):
		return ee.ExitCode(), string(out)
	default:
		t.Fatalf("running helper process: %v", err)
		return -1, ""
	}
}

// checkpointedLog writes a 5-record log with hybrid checkpoints and returns
// the log, Ed25519 seed and ML-DSA seed paths.
func checkpointedLog(t *testing.T) (logPath, edSeed, pqSeed string) {
	t.Helper()
	dir := t.TempDir()
	edSeed = filepath.Join(dir, "audit.seed")
	pqSeed = filepath.Join(dir, "audit_pq.seed")
	seed := bytes.Repeat([]byte{3}, ed25519.SeedSize)
	if err := os.WriteFile(edSeed, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	ps := bytes.Repeat([]byte{9}, pqsig.SeedSize)
	if err := os.WriteFile(pqSeed, ps, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(dir, "audit.log")
	l, err := audit.Open(logPath, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ConfigureCheckpoints("test", pqSeed, 2, 3600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := l.Append(audit.Entry{Outcome: "executed", Command: "uptime"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return logPath, edSeed, pqSeed
}

func TestAuditVerifyPQ(t *testing.T) {
	t.Parallel()
	logPath, edSeed, pqSeed := checkpointedLog(t)

	code, out := runVerifySubprocess(t, "--log", logPath, "--key", edSeed, "--pq-key", pqSeed)
	if code != 0 || !strings.Contains(out, "records up to seq 5 of "+logPath) || !strings.Contains(out, "the whole verified chain is covered") {
		t.Fatalf("clean log: exit %d\n%s", code, out)
	}
	code, out = runVerifySubprocess(t, "--log", logPath, "--all", "--key", edSeed, "--pq-key", pqSeed)
	if code != 0 || !strings.Contains(out, "post-quantum protected") {
		t.Fatalf("--all: exit %d\n%s", code, out)
	}
	code, out = runVerifySubprocess(t, "--log", logPath, "--key", edSeed)
	if code != 0 || !strings.Contains(out, "1 checkpoint file(s) present but not verified") {
		t.Fatalf("without --pq-key: exit %d\n%s", code, out)
	}
	code, out = runVerifySubprocess(t, "--log", logPath, "--pq-key", pqSeed)
	if code == 0 || !strings.Contains(out, "--pq-key needs --key") {
		t.Fatalf("--pq-key alone: exit %d\n%s", code, out)
	}
	// The wrong ML-DSA key (here: the Ed25519 seed, also 32 bytes) fails.
	code, out = runVerifySubprocess(t, "--log", logPath, "--key", edSeed, "--pq-key", edSeed)
	if code == 0 || !strings.Contains(out, "ML-DSA-65 signature invalid") {
		t.Fatalf("wrong pq key: exit %d\n%s", code, out)
	}
	// Checkpoints removed: with the PQ key this is a failure, not a pass.
	if err := os.Remove(logPath + audit.CheckpointSuffix); err != nil {
		t.Fatal(err)
	}
	code, out = runVerifySubprocess(t, "--log", logPath, "--key", edSeed, "--pq-key", pqSeed)
	if code == 0 || !strings.Contains(out, "the log predates audit_pq_key, or its checkpoints were removed") ||
		!strings.Contains(out, "all 5 rest on Ed25519 alone") {
		t.Fatalf("checkpoints removed: exit %d\n%s", code, out)
	}
}

func TestPrintCheckpointReportTail(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	printCheckpointReport(&b, audit.CheckpointReport{
		Checkpoints: 3, Protected: true, LastSeq: 40, LastFile: "audit.log",
		LastTime: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Unprotected: 7,
	}, 47, true)
	want := "PQ: 3 valid hybrid checkpoint(s) (Ed25519 + ML-DSA-65); records up to seq 40 of audit.log (checkpoint signed 2026-12-01T10:00:00Z) are post-quantum protected\n" +
		"PQ: the 7 record(s) after seq 40 rest on Ed25519 alone until the next checkpoint\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}
