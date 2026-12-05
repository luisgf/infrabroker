package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
)

// testPQKey returns a deterministic ML-DSA-65 key (seed = b * 32).
func testPQKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{b}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testPub() ed25519.PublicKey { return testKey().Public().(ed25519.PublicKey) }

// openCheckpointed opens a log at path with checkpoints every `every` records.
func openCheckpointed(t *testing.T, path string, every int) *Log {
	t.Helper()
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := l.EnableCheckpoints(testPQKey(t, 7), every, time.Hour); err != nil {
		l.Close()
		t.Fatalf("EnableCheckpoints: %v", err)
	}
	return l
}

func appendRecords(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Append(Entry{Outcome: "executed", Command: "uptime"}); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
}

// writeCheckpointedLog writes n records with checkpoints every `every` and
// closes the log cleanly (shutdown checkpoint).
func writeCheckpointedLog(t *testing.T, n, every int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l := openCheckpointed(t, path, every)
	appendRecords(t, l, n)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readCheckpointFile(t *testing.T, path string) []Checkpoint {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []Checkpoint
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var c Checkpoint
		if err := json.Unmarshal(line, &c); err != nil {
			t.Fatalf("checkpoint line: %v", err)
		}
		out = append(out, c)
	}
	return out
}

// verifyCP runs VerifyFileCheckpoints now, strict, and collects the reports.
func verifyCP(t *testing.T, path string, pq *mldsa.PublicKey) (int, []string, CheckpointReport) {
	t.Helper()
	return verifyCPOpts(t, path, pq, CheckpointOptions{})
}

// verifyCPOpts is verifyCP with explicit options (the clock, the archive flag).
func verifyCPOpts(t *testing.T, path string, pq *mldsa.PublicKey, opts CheckpointOptions) (int, []string, CheckpointReport) {
	t.Helper()
	var msgs []string
	total, errs, rep := VerifyFileCheckpoints(path, testPub(), pq, opts, func(f string, a ...any) {
		msgs = append(msgs, fmt.Sprintf(f, a...))
	})
	if errs != len(msgs) {
		t.Fatalf("errs=%d but %d reports: %q", errs, len(msgs), msgs)
	}
	return total, msgs, rep
}

func wantReport(t *testing.T, msgs []string, sub string) {
	t.Helper()
	for _, m := range msgs {
		if strings.Contains(m, sub) {
			return
		}
	}
	t.Fatalf("no report contains %q; got %q", sub, msgs)
}

// forgeRewrite re-signs the log with the Ed25519 key after mutate changed some
// records: what an attacker who can forge Ed25519 can do to the log itself.
func forgeRewrite(t *testing.T, path string, mutate func(i int, e *Entry)) {
	t.Helper()
	entries := readEntries(t, path)
	var out bytes.Buffer
	prev := ""
	if len(entries) > 0 {
		prev = entries[0].e.PrevHash
	}
	for i, it := range entries {
		e := it.e
		mutate(i, &e)
		e.PrevHash = prev
		e.Sig = ""
		payload, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(testKey(), payload))
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(line)
		out.WriteByte('\n')
		sum := sha256.Sum256(line)
		prev = hex.EncodeToString(sum[:])
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// keepCheckpoints rewrites the sidecar keeping only the lines keep selects.
func keepCheckpoints(t *testing.T, sidecar string, keep func(i int, c Checkpoint) bool) {
	t.Helper()
	data, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for i, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		var c Checkpoint
		if err := json.Unmarshal(line, &c); err != nil {
			t.Fatal(err)
		}
		if keep(i, c) {
			out.Write(line)
			out.WriteByte('\n')
		}
	}
	if err := os.WriteFile(sidecar, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCheckpointRoundTrip: the cadence (first record, every N, shutdown) and a
// clean verification that reports the whole log as PQ-protected.
func TestCheckpointRoundTrip(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 8, 3)
	cps := readCheckpointFile(t, path+CheckpointSuffix)
	var got []string
	for _, c := range cps {
		got = append(got, fmt.Sprintf("%d:%s", c.Seq, c.Reason))
		if c.Every != 3 {
			t.Errorf("checkpoint seq %d: every=%d, want 3", c.Seq, c.Every)
		}
	}
	if want := "1:startup 4:entries 7:entries 8:shutdown"; strings.Join(got, " ") != want {
		t.Fatalf("checkpoints %q, want %q", strings.Join(got, " "), want)
	}
	fi, err := os.Stat(path + CheckpointSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("sidecar mode %v, want 0600", fi.Mode().Perm())
	}
	total, msgs, rep := verifyCP(t, path, testPQKey(t, 7).PublicKey())
	if total != 8 || len(msgs) != 0 {
		t.Fatalf("total=%d reports=%q", total, msgs)
	}
	if !rep.Protected || rep.LastSeq != 8 || rep.Unprotected != 0 || rep.Checkpoints != 4 || rep.Sidecars != 1 {
		t.Fatalf("report %+v", rep)
	}
	// The log lines are unchanged: the plain verifier (and so the previous
	// release's) still accepts a log written with checkpoints.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, errs := Verify(f, testPub(), func(string, ...any) {}); errs != 0 {
		t.Fatalf("plain Verify: %d errors", errs)
	}
}

// TestCheckpointTailAfterCrash: records after the last checkpoint (no clean
// shutdown) are reported as Ed25519-only, not as an error, while within the
// promised cadence.
func TestCheckpointTailAfterCrash(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	l := openCheckpointed(t, path, 5)
	appendRecords(t, l, 9) // checkpoints at 1 and 6; 7..9 uncovered
	// Simulate a crash: snapshot the files before Close writes its checkpoint.
	logBytes, _ := os.ReadFile(path)
	cpBytes, _ := os.ReadFile(path + CheckpointSuffix)
	l.Close()
	os.WriteFile(path, logBytes, 0o600)
	os.WriteFile(path+CheckpointSuffix, cpBytes, 0o600)

	_, msgs, rep := verifyCP(t, path, testPQKey(t, 7).PublicKey())
	if len(msgs) != 0 {
		t.Fatalf("reports %q", msgs)
	}
	if rep.LastSeq != 6 || rep.Unprotected != 3 {
		t.Fatalf("report %+v, want last seq 6 and 3 unprotected", rep)
	}

	// The restart checkpoints the crash tail at once.
	l2 := openCheckpointed(t, path, 5)
	l2.Close()
	_, msgs, rep = verifyCP(t, path, testPQKey(t, 7).PublicKey())
	if len(msgs) != 0 || rep.LastSeq != 9 || rep.Unprotected != 0 {
		t.Fatalf("after restart: reports %q, report %+v", msgs, rep)
	}
}

// TestCheckpointTamper: what an attacker who can forge Ed25519 but not ML-DSA
// can do to the log and the sidecar, and what verify reports.
func TestCheckpointTamper(t *testing.T) {
	t.Parallel()
	pq := testPQKey(t, 7).PublicKey()
	cases := []struct {
		name   string
		tamper func(t *testing.T, path string)
		want   string // "" = must verify clean
	}{
		{"rewrite a covered record", func(t *testing.T, path string) {
			forgeRewrite(t, path, func(i int, e *Entry) {
				if i == 4 {
					e.Command = "rm -rf /"
				}
			})
		}, "matches no record"},
		{"rewrite between two checkpoints and drop the later ones", func(t *testing.T, path string) {
			forgeRewrite(t, path, func(i int, e *Entry) {
				if i == 4 {
					e.Command = "rm -rf /"
				}
			})
			keepCheckpoints(t, path+CheckpointSuffix, func(_ int, c Checkpoint) bool { return c.Seq < 5 })
		}, "records after the last checkpoint"},
		{"rewrite everything and drop every checkpoint", func(t *testing.T, path string) {
			forgeRewrite(t, path, func(i int, e *Entry) { e.Host = "elsewhere" })
			os.Remove(path + CheckpointSuffix)
		}, "no valid checkpoint covers any of the 20 records"},
		{"drop a checkpoint between two others", func(t *testing.T, path string) {
			keepCheckpoints(t, path+CheckpointSuffix, func(_ int, c Checkpoint) bool { return c.Seq != 9 })
		}, "records between the checkpoint at seq 5"},
		{"truncate the log below a checkpoint", func(t *testing.T, path string) {
			entries := readEntries(t, path)
			var out bytes.Buffer
			for _, e := range entries[:15] {
				out.Write(e.raw)
				out.WriteByte('\n')
			}
			os.WriteFile(path, out.Bytes(), 0o600)
		}, "matches no record"},
		{"truncate log and sidecar together after a checkpoint", func(t *testing.T, path string) {
			// The residual of gap #14: a consistent truncation to an earlier
			// checkpoint is not detectable locally.
			entries := readEntries(t, path)
			var out bytes.Buffer
			for _, e := range entries[:17] {
				out.Write(e.raw)
				out.WriteByte('\n')
			}
			os.WriteFile(path, out.Bytes(), 0o600)
			keepCheckpoints(t, path+CheckpointSuffix, func(_ int, c Checkpoint) bool { return c.Seq <= 17 })
		}, ""},
		{"forged checkpoint: Ed25519 valid, ML-DSA from another key", func(t *testing.T, path string) {
			appendForgedCheckpoint(t, path, testKey(), testPQKey(t, 9))
		}, "ML-DSA-65 signature invalid"},
		{"forged checkpoint: ML-DSA valid, Ed25519 from another key", func(t *testing.T, path string) {
			_, other, _ := ed25519.GenerateKey(nil)
			appendForgedCheckpoint(t, path, other, testPQKey(t, 7))
		}, "Ed25519 signature invalid"},
		{"checkpoint with a truncated ML-DSA signature", func(t *testing.T, path string) {
			mutateLastCheckpoint(t, path, func(c *Checkpoint) { c.MLDSA65 = c.MLDSA65[:40] })
		}, "invalid checkpoint"},
		{"checkpoint with an empty Ed25519 signature", func(t *testing.T, path string) {
			mutateLastCheckpoint(t, path, func(c *Checkpoint) { c.Ed25519 = "" })
		}, "Ed25519 signature is 0 bytes"},
		{"checkpoint field changed after signing", func(t *testing.T, path string) {
			mutateLastCheckpoint(t, path, func(c *Checkpoint) { c.Every = 1000 })
		}, "invalid checkpoint"},
		{"period changed after signing", func(t *testing.T, path string) {
			mutateLastCheckpoint(t, path, func(c *Checkpoint) { c.PeriodMS *= 1000 })
		}, "invalid checkpoint"},
		{"checkpoint without a period, both signatures valid", func(t *testing.T, path string) {
			// A checkpoint must sign its time promise: one without it (the
			// pre-#884 format) is refused, never read as a default period.
			appendSignedCheckpoint(t, path, func(c *Checkpoint) { c.PeriodMS = 0 })
		}, "period_ms=0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// 20 records, every 4: checkpoints at 1, 5, 9, 13, 17; 18..20 at shutdown.
			path := writeCheckpointedLog(t, 20, 4)
			tc.tamper(t, path)
			_, msgs, _ := verifyCP(t, path, pq)
			if tc.want == "" {
				if len(msgs) != 0 {
					t.Fatalf("reports %q, want none", msgs)
				}
				return
			}
			wantReport(t, msgs, tc.want)
		})
	}
}

// appendForgedCheckpoint signs a checkpoint over the log's real head with the
// given keys and appends it to the sidecar.
func appendForgedCheckpoint(t *testing.T, path string, ed ed25519.PrivateKey, pq *mldsa.PrivateKey) {
	t.Helper()
	appendCheckpointWith(t, path, ed, pq, func(*Checkpoint) {})
}

// appendSignedCheckpoint appends a checkpoint over the log's real head signed
// with the real keys, after mutate changed its fields.
func appendSignedCheckpoint(t *testing.T, path string, mutate func(*Checkpoint)) {
	t.Helper()
	appendCheckpointWith(t, path, testKey(), testPQKey(t, 7), mutate)
}

func appendCheckpointWith(t *testing.T, path string, ed ed25519.PrivateKey, pq *mldsa.PrivateKey, mutate func(*Checkpoint)) {
	t.Helper()
	entries := readEntries(t, path)
	last := entries[len(entries)-1]
	sum := sha256.Sum256(last.raw)
	c := Checkpoint{Type: checkpointType, Version: checkpointVersion, Seq: last.e.Seq,
		Head: hex.EncodeToString(sum[:]), Time: time.Now().UTC(), Every: 1 << 30, PeriodMS: 3600000, Reason: "shutdown"}
	mutate(&c)
	edSig, pqSig, err := signHybrid(ed, pq, c.signedBytes())
	if err != nil {
		t.Fatal(err)
	}
	c.Ed25519 = base64.StdEncoding.EncodeToString(edSig)
	c.MLDSA65 = base64.StdEncoding.EncodeToString(pqSig)
	line, _ := json.Marshal(c)
	f, err := os.OpenFile(path+CheckpointSuffix, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

func mutateLastCheckpoint(t *testing.T, path string, mutate func(*Checkpoint)) {
	t.Helper()
	cps := readCheckpointFile(t, path+CheckpointSuffix)
	var out bytes.Buffer
	for i, c := range cps {
		if i == len(cps)-1 {
			mutate(&c)
		}
		line, _ := json.Marshal(c)
		out.Write(line)
		out.WriteByte('\n')
	}
	os.WriteFile(path+CheckpointSuffix, out.Bytes(), 0o600)
}

// TestCheckpointOldLogCompatibility: a log written without checkpoints still
// verifies without the PQ key, and with the PQ key it fails loudly instead of
// passing as protected.
func TestCheckpointOldLogCompatibility(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "old.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	appendRecords(t, l, 5)
	l.Close()
	if _, err := os.Stat(path + CheckpointSuffix); !os.IsNotExist(err) {
		t.Fatalf("a log without audit_pq_key must not get a sidecar (stat: %v)", err)
	}
	total, msgs, rep := verifyCP(t, path, nil)
	if total != 5 || len(msgs) != 0 || rep.Sidecars != 0 || rep.Protected {
		t.Fatalf("without PQ key: total=%d reports=%q rep=%+v", total, msgs, rep)
	}
	_, msgs, rep = verifyCP(t, path, testPQKey(t, 7).PublicKey())
	wantReport(t, msgs, "the log predates audit_pq_key")
	if rep.Protected || rep.Unprotected != 5 {
		t.Fatalf("with PQ key: rep=%+v", rep)
	}

	// Enabling the key on the existing log covers its whole history at startup.
	l2 := openCheckpointed(t, path, 100)
	l2.Close()
	_, msgs, rep = verifyCP(t, path, testPQKey(t, 7).PublicKey())
	if len(msgs) != 0 || rep.LastSeq != 5 || rep.Unprotected != 0 {
		t.Fatalf("after enabling: reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointNeedsEd25519Key: the hybrid check refuses to run on the
// ML-DSA half alone.
func TestCheckpointNeedsEd25519Key(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 3, 2)
	var msgs []string
	_, errs, _ := VerifyFileCheckpoints(path, nil, testPQKey(t, 7).PublicKey(), CheckpointOptions{}, func(f string, a ...any) {
		msgs = append(msgs, fmt.Sprintf(f, a...))
	})
	if errs == 0 {
		t.Fatal("verified checkpoints without the Ed25519 key")
	}
	wantReport(t, msgs, "needs the Ed25519 audit key")
}

// TestCheckpointRotation: rotation checkpoints the closing segment, moves its
// sidecar along, and the whole chain verifies with --all semantics.
func TestCheckpointRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	l := openCheckpointed(t, path, 1000)
	l.mu.Lock()
	l.maxFileSize = 2000 // a few records per segment
	l.mu.Unlock()
	appendRecords(t, l, 30)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	segments, err := discoverSegments(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(segments) < 3 {
		t.Fatalf("want several segments, got %v", segments)
	}
	pq := testPQKey(t, 7).PublicKey()
	for _, seg := range segments {
		_, msgs, rep := verifyCP(t, seg, pq)
		if len(msgs) != 0 || rep.Unprotected != 0 {
			t.Fatalf("%s alone: reports %q rep %+v", seg, msgs, rep)
		}
	}
	var msgs []string
	total, errs, rep := VerifySegmentsCheckpoints(path, testPub(), pq, CheckpointOptions{}, func(f string, a ...any) {
		msgs = append(msgs, fmt.Sprintf(f, a...))
	})
	if total != 30 || errs != 0 || rep.Unprotected != 0 || rep.LastFile != path || rep.Sidecars != len(segments) {
		t.Fatalf("all: total=%d errs=%d reports=%q rep=%+v", total, errs, msgs, rep)
	}

	// A rotated segment whose sidecar was removed ends uncovered: reported,
	// although the cadence (every 1000) alone would not notice.
	os.Remove(segments[1] + CheckpointSuffix)
	msgs = nil
	_, errs, _ = VerifySegmentsCheckpoints(path, testPub(), pq, CheckpointOptions{}, func(f string, a ...any) {
		msgs = append(msgs, fmt.Sprintf(f, a...))
	})
	if errs == 0 {
		t.Fatal("segment without its checkpoints verified clean")
	}
	wantReport(t, msgs, "rotation writes one")
}

// TestCheckpointIntervalTicker: a quiet log is checkpointed by the idle flusher.
func TestCheckpointIntervalTicker(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.EnableCheckpoints(testPQKey(t, 7), 1000, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	appendRecords(t, l, 2) // startup checkpoint at 1; record 2 waits for the timer
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path + CheckpointSuffix)
		if bytes.Contains(data, []byte(`"reason":"interval"`)) {
			cps := readCheckpointFile(t, path+CheckpointSuffix)
			if last := cps[len(cps)-1]; last.Seq != 2 {
				t.Fatalf("interval checkpoint covers seq %d, want 2", last.Seq)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no interval checkpoint written")
}

// TestCheckpointAdoptsInterruptedRotationSidecar: a crash between renaming the
// log and renaming its sidecar is finished by the next Open.
func TestCheckpointAdoptsInterruptedRotationSidecar(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 4, 2)
	seg := path + ".20260101T000000Z"
	if err := os.Rename(path, seg); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := os.Stat(path + CheckpointSuffix); !os.IsNotExist(err) {
		t.Fatalf("active sidecar still present (%v)", err)
	}
	if _, msgs, rep := verifyCP(t, seg, testPQKey(t, 7).PublicKey()); len(msgs) != 0 || rep.LastSeq != 4 {
		t.Fatalf("adopted sidecar: reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointTornSidecarLine: a checkpoint torn by a crash is dropped by the
// writer and ignored by the verifier.
func TestCheckpointTornSidecarLine(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 3, 10)
	f, _ := os.OpenFile(path+CheckpointSuffix, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"type":"audit_checkpoint","v":1,"seq":`)
	f.Close()
	if _, msgs, _ := verifyCP(t, path, testPQKey(t, 7).PublicKey()); len(msgs) != 0 {
		t.Fatalf("torn final line reported: %q", msgs)
	}
	l := openCheckpointed(t, path, 10)
	appendRecords(t, l, 1)
	l.Close()
	_, msgs, rep := verifyCP(t, path, testPQKey(t, 7).PublicKey())
	if len(msgs) != 0 || rep.LastSeq != 4 {
		t.Fatalf("after reopen: reports %q rep %+v", msgs, rep)
	}
}

// TestCheckpointWriteFailureDoesNotFailAppend: an unwritable sidecar degrades
// to Ed25519-only (the record is already durable) and verify reports the gap.
func TestCheckpointWriteFailureDoesNotFailAppend(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.Mkdir(path+CheckpointSuffix, 0o700); err != nil {
		t.Fatal(err)
	}
	l := openCheckpointed(t, path, 2) // empty log: the first checkpoint is deferred
	appendRecords(t, l, 3)
	l.Close()

	// On a non-empty log the failure surfaces at startup instead.
	l2, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if err := l2.EnableCheckpoints(testPQKey(t, 7), 2, time.Hour); err == nil {
		t.Fatal("EnableCheckpoints succeeded with an unwritable sidecar")
	}
}

// TestCheckpointLateReRead: a checkpoint the writer appends while verify walks
// the log is picked up instead of being reported as missing.
func TestCheckpointLateReRead(t *testing.T) {
	t.Parallel()
	path := writeCheckpointedLog(t, 9, 3) // checkpoints at 1, 4, 7, (9 shutdown)
	sidecar := path + CheckpointSuffix
	full, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	// Hide the checkpoints after seq 4, so the walk sees 5 uncovered records
	// (more than every=3) until the late re-read finds them.
	keepCheckpoints(t, sidecar, func(_ int, c Checkpoint) bool { return c.Seq <= 4 })
	var msgs []string
	reportf := func(f string, a ...any) { msgs = append(msgs, fmt.Sprintf(f, a...)) }
	pq := testPQKey(t, 7).PublicKey()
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
	_, errs, rep := verifyWithCheckpoints([]string{path}, "", testPub(), pq, CheckpointOptions{}, reportf, walk)
	if errs != 0 || rep.LastSeq != 9 || rep.Unprotected != 0 {
		t.Fatalf("errs=%d reports=%q rep=%+v", errs, msgs, rep)
	}
}
