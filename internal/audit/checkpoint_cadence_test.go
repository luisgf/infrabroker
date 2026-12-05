package audit

// Tests for the time cadence of the hybrid checkpoints (#884): the idle flusher
// on the writer side, and the overdue-tail rule on the verifier side, including
// the rollback attack that motivated it.

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// waitForCheckpoint polls the sidecar until a checkpoint covers seq.
func waitForCheckpoint(t *testing.T, path string, seq uint64) Checkpoint {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if data, _ := os.ReadFile(path + CheckpointSuffix); len(data) > 0 && data[len(data)-1] == '\n' {
			cps := readCheckpointFile(t, path+CheckpointSuffix)
			if last := cps[len(cps)-1]; last.Seq == seq {
				return last
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no checkpoint covers seq %d", seq)
	return Checkpoint{}
}

func countCheckpoints(t *testing.T, path string) int {
	t.Helper()
	return len(readCheckpointFile(t, path+CheckpointSuffix))
}

// TestCheckpointIdleFlush: records followed by silence are checkpointed when
// the period ends, the checkpoint signs the period, and a log with nothing
// uncovered gets no further checkpoint however long it stays quiet.
func TestCheckpointIdleFlush(t *testing.T) {
	t.Parallel()
	const period = 50 * time.Millisecond
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.EnableCheckpoints(testPQKey(t, 7), 1000, period); err != nil {
		t.Fatal(err)
	}
	appendRecords(t, l, 3) // startup checkpoint at 1; 2 and 3 wait for the flusher
	c := waitForCheckpoint(t, path, 3)
	if c.Reason != "interval" || c.PeriodMS != period.Milliseconds() {
		t.Fatalf("flushed checkpoint %+v, want reason interval and period_ms %d", c, period.Milliseconds())
	}
	n := countCheckpoints(t, path)
	time.Sleep(10 * period)
	if got := countCheckpoints(t, path); got != n {
		t.Fatalf("%d checkpoints written while nothing was uncovered", got-n)
	}
	// Nothing uncovered: even long after the period the log is not overdue.
	_, msgs, rep := verifyCPOpts(t, path, testPQKey(t, 7).PublicKey(),
		CheckpointOptions{Now: func() time.Time { return time.Now().Add(24 * time.Hour) }})
	if len(msgs) != 0 || rep.Unprotected != 0 || rep.StaleTail {
		t.Fatalf("reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointFirstRecordAfterQuietPeriod: a record appended after the
// period ran out is covered before Append returns, so it never sits in an
// overdue tail waiting for the flusher.
func TestCheckpointFirstRecordAfterQuietPeriod(t *testing.T) {
	t.Parallel()
	const period = 30 * time.Millisecond
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.EnableCheckpoints(testPQKey(t, 7), 1000, period); err != nil {
		t.Fatal(err)
	}
	appendRecords(t, l, 1) // startup checkpoint at 1
	time.Sleep(4 * period)
	if n := countCheckpoints(t, path); n != 1 {
		t.Fatalf("%d checkpoints before the second record, want 1", n)
	}
	appendRecords(t, l, 1)
	cps := readCheckpointFile(t, path+CheckpointSuffix)
	if last := cps[len(cps)-1]; last.Seq != 2 || last.Reason != "interval" {
		t.Fatalf("after the second Append the last checkpoint is %+v, want seq 2 (interval)", last)
	}
}

// TestCheckpointFlusherStopsOnClose: Close stops the idle flusher (no
// goroutine outlives the Log) and nothing is written to the sidecar after.
// Not parallel: it counts goroutines.
func TestCheckpointFlusherStopsOnClose(t *testing.T) {
	flushers := func() int {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		return bytes.Count(buf, []byte("audit.(*Log).runCheckpointFlusher"))
	}
	before := flushers()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.EnableCheckpoints(testPQKey(t, 7), 1000, 10*time.Millisecond); err != nil {
		l.Close()
		t.Fatal(err)
	}
	// A goroutine that has not been scheduled yet may not show in the dump.
	for deadline := time.Now().Add(5 * time.Second); flushers() != before+1; {
		if time.Now().After(deadline) {
			l.Close()
			t.Fatalf("%d flushers running, want %d", flushers(), before+1)
		}
		time.Sleep(time.Millisecond)
	}
	appendRecords(t, l, 2)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := flushers(); got != before {
		t.Fatalf("%d flushers after Close, want %d", got, before)
	}
	data, _ := os.ReadFile(path + CheckpointSuffix)
	time.Sleep(50 * time.Millisecond)
	if again, _ := os.ReadFile(path + CheckpointSuffix); !bytes.Equal(data, again) {
		t.Fatal("the sidecar changed after Close")
	}
}

// writeRestartedLog writes 34 records in 17 runs of 2, closing and reopening
// the log between runs, with every=1000 and a one-hour period: 33 checkpoints
// (a startup and a shutdown per run, the first startup at seq 1), none of them
// due to the record count.
func writeRestartedLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	for run := 0; run < 17; run++ {
		l := openCheckpointed(t, path, 1000)
		appendRecords(t, l, 2)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// newestCheckpointAt returns the latest signed time among the checkpoints at seq.
func newestCheckpointAt(t *testing.T, path string, seq uint64) time.Time {
	t.Helper()
	var newest time.Time
	for _, c := range readCheckpointFile(t, path+CheckpointSuffix) {
		if c.Seq == seq && c.Time.After(newest) {
			newest = c.Time
		}
	}
	if newest.IsZero() {
		t.Fatalf("no checkpoint at seq %d", seq)
	}
	return newest
}

// TestCheckpointRollbackAttack is the attack of #884: a forger of Ed25519
// rewrites every record from seq 10 on, re-signs the chain and removes every
// checkpoint at or after seq 10. The tail it leaves (26 records after seq 8)
// is within `every`, so only the time rule catches it: it is an uncovered
// tail, not an error, while the kept checkpoint is younger than its period
// plus the grace, and an error once it is older.
func TestCheckpointRollbackAttack(t *testing.T) {
	t.Parallel()
	pq := testPQKey(t, 7).PublicKey()
	path := writeRestartedLog(t)
	if _, msgs, rep := verifyCP(t, path, pq); len(msgs) != 0 || rep.LastSeq != 34 || rep.Checkpoints != 18 {
		t.Fatalf("clean log: reports %q rep %+v", msgs, rep)
	}
	forgeRewrite(t, path, func(i int, e *Entry) {
		if e.Seq >= 10 {
			e.Command = "forged"
		}
	})
	keepCheckpoints(t, path+CheckpointSuffix, func(_ int, c Checkpoint) bool { return c.Seq < 10 })
	overdue := newestCheckpointAt(t, path, 8).Add(time.Hour + CheckpointGrace)
	at := func(now time.Time, accept bool) CheckpointOptions {
		return CheckpointOptions{Now: func() time.Time { return now }, AcceptStaleTail: accept}
	}

	// Inside the window (now, and the last instant of the grace): an uncovered
	// tail, reported but not an error. This is the residual.
	for _, now := range []time.Time{time.Now(), overdue} {
		_, msgs, rep := verifyCPOpts(t, path, pq, at(now, false))
		if len(msgs) != 0 || rep.LastSeq != 8 || rep.Unprotected != 26 || rep.StaleTail || !rep.Overdue.Equal(overdue) {
			t.Fatalf("at %s: reports %q rep %+v", now, msgs, rep)
		}
	}

	// Past the window: a healthy writer would have checkpointed the tail.
	_, msgs, rep := verifyCPOpts(t, path, pq, at(overdue.Add(time.Nanosecond), false))
	if len(msgs) != 1 || !rep.StaleTail || rep.Unprotected != 26 {
		t.Fatalf("past the window: reports %q rep %+v", msgs, rep)
	}
	for _, want := range []string{
		"26 record(s) after the last checkpoint (seq 8",
		"a healthy writer would have checkpointed them by now",
		"later checkpoints were removed",
		"stopped uncleanly",
		"--accept-stale-tail",
	} {
		wantReport(t, msgs, want)
	}

	// Accepted on request (a copy of a live log taken earlier): no error, but
	// the report still says the tail was overdue.
	_, msgs, rep = verifyCPOpts(t, path, pq, at(overdue.Add(time.Hour), true))
	if len(msgs) != 0 || !rep.StaleTail || rep.Unprotected != 26 {
		t.Fatalf("accepted: reports %q rep %+v", msgs, rep)
	}

	// The same rollback across rotated segments: VerifySegmentsCheckpoints
	// applies the rule too.
	var segMsgs []string
	_, errs, _ := VerifySegmentsCheckpoints(path, testPub(), pq, at(overdue.Add(time.Minute), false), func(f string, a ...any) {
		segMsgs = append(segMsgs, f)
	})
	if errs != 1 || !strings.Contains(segMsgs[0], "a healthy writer would have checkpointed") {
		t.Fatalf("--all: errs=%d reports %q", errs, segMsgs)
	}
}

// TestCheckpointTruncationResidual: cutting the log and its sidecar back to
// an old checkpoint and presenting no tail stays undetectable locally, however
// old the checkpoint (gap #14); the time rule only bounds a tail.
func TestCheckpointTruncationResidual(t *testing.T) {
	t.Parallel()
	pq := testPQKey(t, 7).PublicKey()
	path := writeRestartedLog(t)
	entries := readEntries(t, path)
	var out bytes.Buffer
	for _, e := range entries[:8] {
		out.Write(e.raw)
		out.WriteByte('\n')
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	keepCheckpoints(t, path+CheckpointSuffix, func(_ int, c Checkpoint) bool { return c.Seq <= 8 })
	_, msgs, rep := verifyCPOpts(t, path, pq, CheckpointOptions{Now: func() time.Time { return time.Now().Add(365 * 24 * time.Hour) }})
	if len(msgs) != 0 || rep.LastSeq != 8 || rep.Unprotected != 0 {
		t.Fatalf("reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointCrashTailOverdue: after an unclean stop the tail stays
// uncovered until the next start. Inside the period it is a tail; past it, an
// error whose message names the crash; the restart's startup checkpoint then
// covers it and verification passes again.
func TestCheckpointCrashTailOverdue(t *testing.T) {
	t.Parallel()
	pq := testPQKey(t, 7).PublicKey()
	path := filepath.Join(t.TempDir(), "audit.log")
	l := openCheckpointed(t, path, 1000)
	appendRecords(t, l, 4) // startup checkpoint at 1; 2..4 uncovered
	logBytes, _ := os.ReadFile(path)
	cpBytes, _ := os.ReadFile(path + CheckpointSuffix)
	l.Close()
	os.WriteFile(path, logBytes, 0o600)
	os.WriteFile(path+CheckpointSuffix, cpBytes, 0o600)

	later := CheckpointOptions{Now: func() time.Time { return time.Now().Add(time.Hour + CheckpointGrace + time.Minute) }}
	_, msgs, rep := verifyCPOpts(t, path, pq, later)
	if len(msgs) != 1 || rep.Unprotected != 3 {
		t.Fatalf("crash tail past the period: reports %q rep %+v", msgs, rep)
	}
	wantReport(t, msgs, "the writer stopped uncleanly (crashed or killed) and has not restarted")

	l2 := openCheckpointed(t, path, 1000)
	l2.Close()
	if _, msgs, rep := verifyCPOpts(t, path, pq, later); len(msgs) != 0 || rep.Unprotected != 0 {
		t.Fatalf("after restart: reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointNewestPromiseWins: when a shutdown and the next startup cover
// the same head, the overdue time comes from the newer one, whatever period
// the older one signed.
func TestCheckpointNewestPromiseWins(t *testing.T) {
	t.Parallel()
	pq := testPQKey(t, 7).PublicKey()
	path := writeCheckpointedLog(t, 3, 1000) // startup at 1, shutdown at 3
	newest := newestCheckpointAt(t, path, 3)
	// An older checkpoint at the same head promising a far longer period.
	appendSignedCheckpoint(t, path, func(c *Checkpoint) {
		c.Time = newest.Add(-time.Second)
		c.PeriodMS = (1000 * time.Hour).Milliseconds()
	})
	l := openCheckpointed(t, path, 1000) // startup at 3, one-hour period
	appendRecords(t, l, 1)
	logBytes, _ := os.ReadFile(path)
	cpBytes, _ := os.ReadFile(path + CheckpointSuffix)
	l.Close()
	os.WriteFile(path, logBytes, 0o600)
	os.WriteFile(path+CheckpointSuffix, cpBytes, 0o600)
	_, msgs, rep := verifyCPOpts(t, path, pq, CheckpointOptions{Now: func() time.Time { return time.Now().Add(2 * time.Hour) }})
	if len(msgs) != 1 || !rep.StaleTail || rep.Period != time.Hour {
		t.Fatalf("reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointLateReReadOverdue: a checkpoint the writer appends during the
// walk clears an overdue tail too (not only one longer than `every`).
func TestCheckpointLateReReadOverdue(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 9, 1000) // startup at 1, shutdown at 9
	sidecar := path + CheckpointSuffix
	full, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	keepCheckpoints(t, sidecar, func(_ int, c Checkpoint) bool { return c.Seq == 1 })
	var msgs []string
	reportf := func(f string, a ...any) { msgs = append(msgs, f) }
	walk := func(observe func(string, uint64, string)) (int, int) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		total, _, errs := verify(f, testPub(), reportf, nil, func(seq uint64, h string) { observe(path, seq, h) })
		os.WriteFile(sidecar, full, 0o600) // the writer catches up
		return total, errs
	}
	opts := CheckpointOptions{Now: func() time.Time { return time.Now().Add(2 * time.Hour) }}
	_, errs, rep := verifyWithCheckpoints([]string{path}, "", testPub(), testPQKey(t, 7).PublicKey(), opts, reportf, walk)
	if errs != 0 || rep.LastSeq != 9 || rep.Unprotected != 0 {
		t.Fatalf("errs=%d reports=%q rep=%+v", errs, msgs, rep)
	}
}

// TestEnableCheckpointsPeriodResolution: the period is signed in milliseconds,
// so a shorter one is refused instead of being signed as zero.
func TestEnableCheckpointsPeriodResolution(t *testing.T) {
	t.Parallel()
	l, err := Open(filepath.Join(t.TempDir(), "audit.log"), testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.EnableCheckpoints(testPQKey(t, 7), 10, time.Microsecond); err == nil {
		t.Fatal("a sub-millisecond period was accepted")
	}
}
