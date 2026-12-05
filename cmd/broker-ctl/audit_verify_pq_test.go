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

const (
	verifyHelperEnv = "BROKERCTL_AUDIT_VERIFY_HELPER"
	// verifyNowEnv sets the helper's verification time (RFC 3339).
	verifyNowEnv = "BROKERCTL_AUDIT_VERIFY_NOW"
)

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
	if v := os.Getenv(verifyNowEnv); v != "" {
		now, err := time.Parse(time.RFC3339, v)
		if err != nil {
			t.Fatal(err)
		}
		auditVerifyNow = func() time.Time { return now }
	}
	cmdAuditVerify(args)
	os.Exit(0)
}

func runVerifySubprocess(t *testing.T, args ...string) (int, string) {
	t.Helper()
	return runVerifySubprocessAt(t, time.Time{}, args...)
}

// runVerifySubprocessAt runs `audit verify` with its clock set to now (the
// real clock when now is zero).
func runVerifySubprocessAt(t *testing.T, now time.Time, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestAuditVerifyHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), verifyHelperEnv+"=1")
	if !now.IsZero() {
		cmd.Env = append(cmd.Env, verifyNowEnv+"="+now.UTC().Format(time.RFC3339))
	}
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
	return writeCheckpointedLog(t, 2, false)
}

// writeCheckpointedLog writes 5 records with checkpoints every `every`
// records and a one-hour period. With crash set, the files are restored to
// their state before Close, as after an unclean stop: the records after the
// last checkpoint stay uncovered.
func writeCheckpointedLog(t *testing.T, every int, crash bool) (logPath, edSeed, pqSeed string) {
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
	if err := l.ConfigureCheckpoints("test", pqSeed, every, 3600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := l.Append(audit.Entry{Outcome: "executed", Command: "uptime"}); err != nil {
			t.Fatal(err)
		}
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cpBytes, err := os.ReadFile(logPath + audit.CheckpointSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if crash {
		if err := os.WriteFile(logPath, logBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logPath+audit.CheckpointSuffix, cpBytes, 0o600); err != nil {
			t.Fatal(err)
		}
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
	rep := audit.CheckpointReport{
		Checkpoints: 3, Protected: true, LastSeq: 40, LastFile: "audit.log",
		LastTime: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Period: 15 * time.Minute, Unprotected: 7,
		Overdue: time.Date(2026, 12, 1, 10, 17, 0, 0, time.UTC),
	}
	head := "PQ: 3 valid hybrid checkpoint(s) (Ed25519 + ML-DSA-65); records up to seq 40 of audit.log (checkpoint signed 2026-12-01T10:00:00Z) are post-quantum protected\n"
	printCheckpointReport(&b, rep, 47, true, false)
	want := head + "PQ: the 7 record(s) after seq 40 rest on Ed25519 alone until the next checkpoint (due by 2026-12-01T10:17:00Z)\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}

	rep.StaleTail = true
	b.Reset()
	printCheckpointReport(&b, rep, 47, true, false)
	want = head + "PQ: the 7 record(s) after seq 40 rest on Ed25519 alone, and a checkpoint over them is overdue since 2026-12-01T10:17:00Z (see the error above)\n"
	if b.String() != want {
		t.Fatalf("stale:\ngot:\n%s\nwant:\n%s", b.String(), want)
	}

	b.Reset()
	printCheckpointReport(&b, rep, 47, true, true)
	want = head + "PQ: the 7 record(s) after seq 40 rest on Ed25519 alone; a running writer would have checkpointed them by 2026-12-01T10:17:00Z: " +
		"ACCEPTED on request (--accept-stale-tail), as a copy of a live log taken earlier. On the live log this tail is an error\n"
	if b.String() != want {
		t.Fatalf("accepted:\ngot:\n%s\nwant:\n%s", b.String(), want)
	}
}

// TestAuditVerifyStaleTail: an uncovered tail is reported while fresh, fails
// once a running writer would have checkpointed it, and passes again only with
// the explicit --accept-stale-tail, which says so (#884).
func TestAuditVerifyStaleTail(t *testing.T) {
	t.Parallel()
	logPath, edSeed, pqSeed := writeCheckpointedLog(t, 1000, true) // startup at 1; 2..5 uncovered
	args := []string{"--log", logPath, "--key", edSeed, "--pq-key", pqSeed}

	code, out := runVerifySubprocess(t, args...)
	if code != 0 || !strings.Contains(out, "the 4 record(s) after seq 1 rest on Ed25519 alone until the next checkpoint (due by") {
		t.Fatalf("fresh tail: exit %d\n%s", code, out)
	}
	later := time.Now().Add(2 * time.Hour)
	for _, extra := range [][]string{nil, {"--all"}} {
		code, out = runVerifySubprocessAt(t, later, append(args, extra...)...)
		if code == 0 || !strings.Contains(out, "a healthy writer would have checkpointed them by now") ||
			!strings.Contains(out, "stopped uncleanly") || !strings.Contains(out, "overdue since") {
			t.Fatalf("overdue tail %v: exit %d\n%s", extra, code, out)
		}
	}
	code, out = runVerifySubprocessAt(t, later, append(args, "--accept-stale-tail")...)
	if code != 0 || !strings.Contains(out, "ACCEPTED on request (--accept-stale-tail)") {
		t.Fatalf("accepted: exit %d\n%s", code, out)
	}
	code, out = runVerifySubprocess(t, "--log", logPath, "--key", edSeed, "--accept-stale-tail")
	if code == 0 || !strings.Contains(out, "--accept-stale-tail applies to the checkpoint checks") {
		t.Fatalf("--accept-stale-tail without --pq-key: exit %d\n%s", code, out)
	}
}
