package audit

// Verification of the hybrid checkpoints (#866). The chain is walked exactly as
// Verify/VerifySegments walk it; every record's (seq, line hash) is matched
// against the checkpoints read from the sidecars. A checkpoint is valid only if
// BOTH its Ed25519 and its ML-DSA-65 signature verify.
//
// What an attacker who can forge Ed25519 but not ML-DSA can do, and what this
// reports for each:
//   - rewrite a record covered by a checkpoint: the line hash changes, so that
//     checkpoint (and every later one) matches no record -> error;
//   - drop checkpoints to hide such a rewrite: every checkpoint at or after the
//     rewritten record must go, so the records after the newest one left form
//     an uncovered tail. It is an error when the tail is longer than the
//     `every` that checkpoint signs, or when the verification time is later
//     than that checkpoint's signed time plus its signed `period` plus
//     CheckpointGrace (#884: a healthy writer covers every record within the
//     period); with no checkpoint left at all -> error ("no checkpoint");
//   - rewrite only records after the newest checkpoint, or roll back to a
//     checkpoint signed less than `period` + CheckpointGrace ago and rewrite
//     the records after it: not detectable, by construction. Those records
//     were all appended after that checkpoint was signed, so this window is the
//     last `period` + grace of activity. The report states the last
//     PQ-protected seq and how many records after it rest on Ed25519 alone.
//   - truncate the log and its sidecar together back to a checkpoint and
//     present no tail: not detectable locally, however old the checkpoint, the
//     tail-truncation residual of THREAT_MODEL gap #14 (only an off-host copy
//     shows it).
// The time check trusts only the ML-DSA-signed checkpoint time and the
// verifier's clock, never a record's own timestamp (a forger sets those). It
// cannot tell removed checkpoints from a writer that stopped uncleanly and has
// not restarted, or from checkpoint writes that keep failing: all three leave
// an old uncovered tail, and all three are reported, because the tail rests on
// Ed25519 alone either way. A copy of a live log taken earlier legitimately
// ends in such a tail: CheckpointOptions.AcceptStaleTail accepts it on request.
// A checkpoint dropped between two surviving ones hides nothing (the later one
// still commits to everything before it) but is still reported, since the
// writer never leaves more than `every` records between two checkpoints.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// CheckpointGrace is added to a checkpoint's signed period before an uncovered
// tail after it counts as overdue. It absorbs clock skew between the writer and
// the verifier, a flusher timer firing late on a loaded host, and a checkpoint
// in progress (an fsync of the log and of the sidecar on a slow disk, and a
// retry after a failed write, at most checkpointRetry later). Every second of
// it widens the window in which a forger of Ed25519 can roll the log back to a
// checkpoint, so it is small next to the default period (15 minutes).
const CheckpointGrace = 2 * time.Minute

// CheckpointOptions tunes the checkpoint checks of VerifyFileCheckpoints and
// VerifySegmentsCheckpoints. The zero value is the strict default.
type CheckpointOptions struct {
	// Now returns the verification time (nil: time.Now). An uncovered tail is
	// overdue when Now is later than the newest checkpoint's signed time plus
	// its signed period plus CheckpointGrace.
	Now func() time.Time
	// AcceptStaleTail accepts an overdue tail instead of failing: for a copy of
	// a live log taken earlier, whose newest records were legitimately not yet
	// checkpointed when it was copied. The report still marks it (StaleTail).
	AcceptStaleTail bool
}

func (o CheckpointOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// CheckpointReport says how much of a verified chain the hybrid checkpoints
// protect.
type CheckpointReport struct {
	Sidecars    int           // checkpoint sidecar files found next to the verified files
	Checkpoints int           // valid checkpoints that cover a record of the chain
	Protected   bool          // at least one record is covered
	LastSeq     uint64        // seq of the newest covered record
	LastFile    string        // the file holding that record
	LastTime    time.Time     // when the newest covering checkpoint was signed
	Period      time.Duration // the period that checkpoint signs
	Unprotected int           // records after the newest covered one: Ed25519 only
	// Overdue is set when Unprotected > 0: the time after which a healthy
	// writer has covered those records, LastTime + Period + CheckpointGrace.
	Overdue time.Time
	// StaleTail: the Unprotected records were still uncovered after Overdue.
	// An error unless CheckpointOptions.AcceptStaleTail was set.
	StaleTail bool
}

// VerifyFileCheckpoints verifies one log file exactly like Verify and, when pq
// is non-nil, checks the hybrid checkpoints in its sidecar (path +
// CheckpointSuffix) against it. pub is required with pq: the checkpoints carry
// an Ed25519 signature too. With pq nil only rep.Sidecars is filled in.
func VerifyFileCheckpoints(path string, pub ed25519.PublicKey, pq *mldsa.PublicKey, opts CheckpointOptions, reportf func(string, ...any)) (total, errs int, rep CheckpointReport) {
	walk := func(observe func(string, uint64, string)) (int, int) {
		f, err := os.Open(path)
		if err != nil {
			reportf("open: %v", err)
			return 0, 1
		}
		defer f.Close()
		var obs func(uint64, string)
		if observe != nil {
			obs = func(seq uint64, hash string) { observe(path, seq, hash) }
		}
		t, _, e := verify(f, pub, reportf, nil, obs)
		return t, e
	}
	return verifyWithCheckpoints([]string{path}, "", pub, pq, opts, reportf, walk)
}

// VerifySegmentsCheckpoints is VerifySegments plus, when pq is non-nil, the
// hybrid checkpoints of every segment's sidecar, matched across the whole
// chain (a checkpoint may sit in any segment's sidecar; what binds it is the
// record hash it signs).
func VerifySegmentsCheckpoints(logPath string, pub ed25519.PublicKey, pq *mldsa.PublicKey, opts CheckpointOptions, reportf func(string, ...any)) (total, errs int, rep CheckpointReport) {
	files, _ := discoverSegments(logPath) // a listing error is reported by verifySegments
	walk := func(observe func(string, uint64, string)) (int, int) {
		return verifySegments(logPath, pub, reportf, observe)
	}
	return verifyWithCheckpoints(files, logPath, pub, pq, opts, reportf, walk)
}

// verifyWithCheckpoints runs walk with the checkpoint tracker. active is the
// active log path when files are a rotated segment set, "" for one file.
func verifyWithCheckpoints(files []string, active string, pub ed25519.PublicKey, pq *mldsa.PublicKey, opts CheckpointOptions, reportf func(string, ...any),
	walk func(observe func(string, uint64, string)) (int, int)) (total, errs int, rep CheckpointReport) {
	var sidecars []string
	for _, f := range files {
		if _, err := os.Stat(f + CheckpointSuffix); err == nil {
			sidecars = append(sidecars, f+CheckpointSuffix)
		}
	}
	if pq == nil {
		total, errs = walk(nil)
		rep.Sidecars = len(sidecars)
		return total, errs, rep
	}
	if len(pub) != ed25519.PublicKeySize {
		total, errs = walk(nil)
		reportf("checkpoints: verifying them needs the Ed25519 audit key too (both signatures are required)")
		return total, errs + 1, CheckpointReport{Sidecars: len(sidecars)}
	}
	t := &cpTracker{byHead: map[string][]*loadedCheckpoint{}, reportf: reportf, active: active, opts: opts}
	seen := map[string]int{} // sidecar -> lines read, for the late re-read
	for _, sc := range sidecars {
		cps, n, e := readCheckpoints(sc, 0, pub, pq, reportf)
		seen[sc] = n
		t.errs += e
		t.add(cps)
	}
	total, errs = walk(t.observe)
	// A live writer may have checkpointed records read during the walk after the
	// sidecar was loaded: re-read the newest file's sidecar before calling the
	// tail short of checkpoints.
	late := func() []*loadedCheckpoint {
		if len(files) == 0 {
			return nil
		}
		sc := files[len(files)-1] + CheckpointSuffix
		cps, _, e := readCheckpoints(sc, seen[sc], pub, pq, reportf)
		t.errs += e
		return cps
	}
	t.finish(total, late)
	t.rep.Sidecars = len(sidecars)
	return total, errs + t.errs, t.rep
}

// loadedCheckpoint is a checkpoint whose two signatures verified.
type loadedCheckpoint struct {
	Checkpoint
	file    string
	line    int
	matched bool
}

// readCheckpoints reads the sidecar at path, skipping its first `from` lines,
// and returns the checkpoints whose signatures both verify; every other line
// is reported. A missing sidecar holds no checkpoint. A final line without its
// newline that does not verify is the fragment of a write in progress or torn
// by a crash: it carries no complete signature and is skipped silently (it can
// only hide a checkpoint, which the cadence check accounts for).
func readCheckpoints(path string, from int, pub ed25519.PublicKey, pq *mldsa.PublicKey, reportf func(string, ...any)) (cps []*loadedCheckpoint, lines, errs int) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, 0
	}
	if err != nil {
		reportf("%s: %v", path, err)
		return nil, 0, 1
	}
	parts := bytes.Split(data, []byte{'\n'})
	unterminated := len(parts[len(parts)-1]) > 0
	if !unterminated {
		parts = parts[:len(parts)-1]
	}
	for i, b := range parts {
		lines = i + 1
		if i < from || isBlankLine(b) {
			continue
		}
		c, err := parseCheckpoint(b, pub, pq)
		if err != nil {
			if unterminated && i == len(parts)-1 {
				lines = i // not consumed: re-read it if it completes
				break
			}
			reportf("%s:%d: invalid checkpoint: %v", path, i+1, err)
			errs++
			continue
		}
		cps = append(cps, &loadedCheckpoint{Checkpoint: c, file: path, line: i + 1})
	}
	return cps, lines, errs
}

// parseCheckpoint decodes one sidecar line and verifies both signatures.
func parseCheckpoint(b []byte, pub ed25519.PublicKey, pq *mldsa.PublicKey) (Checkpoint, error) {
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("malformed: %v", err)
	}
	switch {
	case c.Type != checkpointType:
		return c, fmt.Errorf("type %q, want %q", c.Type, checkpointType)
	case c.Version != checkpointVersion:
		return c, fmt.Errorf("unsupported version %d (this verifier knows %d; use a newer broker-ctl)", c.Version, checkpointVersion)
	case c.Every < 1:
		return c, fmt.Errorf("every=%d, want >= 1", c.Every)
	case c.PeriodMS < 1:
		return c, fmt.Errorf("period_ms=%d, want >= 1 (a checkpoint must sign its period)", c.PeriodMS)
	}
	if h, err := hex.DecodeString(c.Head); err != nil || len(h) != 32 {
		return c, fmt.Errorf("head %q is not a hex SHA-256", c.Head)
	}
	edSig, err := strictBase64(c.Ed25519)
	if err != nil {
		return c, fmt.Errorf("ed25519_sig: %v", err)
	}
	pqSig, err := strictBase64(c.MLDSA65)
	if err != nil {
		return c, fmt.Errorf("mldsa65_sig: %v", err)
	}
	if err := verifyHybrid(pub, pq, c.signedBytes(), edSig, pqSig); err != nil {
		return c, fmt.Errorf("seq %d: %v", c.Seq, err)
	}
	return c, nil
}

// strictBase64 decodes standard base64 and requires the canonical spelling.
func strictBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("non-canonical base64")
	}
	return b, nil
}

// maxTail bounds the record hashes kept after the newest matched checkpoint for
// the late re-read (about 100 bytes each).
const maxTail = 1 << 16

type lineRef struct {
	file string
	seq  uint64
	hash string
}

// cpTracker places checkpoints on the chain as it is walked, in order.
type cpTracker struct {
	byHead   map[string][]*loadedCheckpoint
	all      []*loadedCheckpoint // loaded before the walk (late ones excluded)
	reportf  func(string, ...any)
	errs     int
	since    int       // records after the newest matched checkpoint (all, before the first)
	interval int       // `every` promised by the newest matched checkpoint
	overdue  time.Time // signed time + period + grace of the newest matched checkpoint
	matched  bool      // a checkpoint has matched
	tail     []lineRef
	overflow bool
	rep      CheckpointReport

	active string // active log path when walking a segment set, else ""
	cur    string // file of the record observed last
	opts   CheckpointOptions
}

func (t *cpTracker) add(cps []*loadedCheckpoint) {
	for _, c := range cps {
		t.byHead[c.Head] = append(t.byHead[c.Head], c)
		t.all = append(t.all, c)
	}
}

func (t *cpTracker) fail(format string, args ...any) {
	t.reportf(format, args...)
	t.errs++
}

// observe is called for every record of the chain, in order.
func (t *cpTracker) observe(file string, seq uint64, hash string) {
	if t.cur != "" && file != t.cur {
		t.segmentEnd()
	}
	t.cur = file
	t.since++
	var cover *loadedCheckpoint
	every := 0
	for _, c := range t.byHead[hash] {
		c.matched = true
		if c.Seq != seq {
			t.fail("%s:%d: checkpoint signs seq %d, but the record with that hash in %s is seq %d", c.file, c.line, c.Seq, file, seq)
			continue
		}
		// Several checkpoints may cover one head (a shutdown and the next
		// startup): the record cadence after it is the larger promise, and the
		// time promise is the newest checkpoint's (its writer appended the
		// records after it), the shorter on a tie.
		every = max(every, c.Every)
		if cover == nil || c.Time.After(cover.Time) || (c.Time.Equal(cover.Time) && c.PeriodMS < cover.PeriodMS) {
			cover = c
		}
	}
	if cover == nil {
		if len(t.tail) < maxTail {
			t.tail = append(t.tail, lineRef{file, seq, hash})
		} else {
			t.overflow = true
		}
		return
	}
	if t.matched && t.since > t.interval {
		t.fail("%s: %d records between the checkpoint at seq %d (%s) and the one at seq %d, more than the %d the writer allows: checkpoints were removed or failed to be written",
			file, t.since, t.rep.LastSeq, t.rep.LastFile, seq, t.interval)
	}
	period := time.Duration(cover.PeriodMS) * time.Millisecond
	t.since, t.interval, t.matched = 0, every, true
	t.overdue = cover.Time.Add(period + CheckpointGrace)
	t.tail, t.overflow = t.tail[:0], false
	t.rep.Checkpoints++
	t.rep.Protected = true
	t.rep.LastSeq, t.rep.LastFile, t.rep.LastTime, t.rep.Period = seq, file, cover.Time, period
}

// stale reports whether records follow the newest matched checkpoint and a
// healthy writer would have covered them by now.
func (t *cpTracker) stale(now time.Time) bool {
	return t.matched && t.since > 0 && now.After(t.overdue)
}

// segmentEnd checks that a rotated segment ends on a checkpoint: once the log
// has checkpoints, rotation writes one over the segment's last record, so a
// segment that ends uncovered lost its checkpoints. Only known when walking a
// segment set (a lone file may be the active one).
func (t *cpTracker) segmentEnd() {
	if t.active == "" || t.cur == t.active || !t.matched || t.since == 0 {
		return
	}
	t.fail("%s: its last %d records are not covered by a checkpoint, but rotation writes one: the segment's checkpoints were removed or failed to be written",
		t.cur, t.since)
}

// finish runs the end-of-chain checks: the late re-read (see
// verifyWithCheckpoints), checkpoints that matched no record, and the records
// after the newest checkpoint.
func (t *cpTracker) finish(total int, late func() []*loadedCheckpoint) {
	now := t.opts.now()
	short := !t.matched || t.since > t.interval || t.stale(now)
	if total > 0 && short && !t.overflow {
		if cps := late(); len(cps) > 0 {
			for _, c := range cps {
				t.byHead[c.Head] = append(t.byHead[c.Head], c)
			}
			tail := t.tail
			t.tail = nil
			t.since -= len(tail)
			for _, r := range tail {
				t.observe(r.file, r.seq, r.hash)
			}
		}
	}
	if t.cur != "" {
		t.segmentEnd() // the active file was empty: the walk ended on a rotated segment
	}
	for _, c := range t.all {
		if !c.matched {
			t.fail("%s:%d: checkpoint for seq %d (signed %s) matches no record: a record it covers was rewritten or removed, or the log was truncated",
				c.file, c.line, c.Seq, c.Time.Format(time.RFC3339))
		}
	}
	t.rep.Unprotected = t.since
	if t.matched && t.since > 0 {
		t.rep.Overdue = t.overdue
		t.rep.StaleTail = t.stale(now)
	}
	switch {
	case total == 0:
	case !t.matched:
		t.fail("no valid checkpoint covers any of the %d records: the log predates audit_pq_key, or its checkpoints were removed", total)
	case t.since > t.interval:
		t.fail("%d records after the last checkpoint (seq %d, %s), more than the %d the writer allows: later checkpoints were removed or failed to be written",
			t.since, t.rep.LastSeq, t.rep.LastFile, t.interval)
	}
	if t.rep.StaleTail && !t.opts.AcceptStaleTail {
		t.failStaleTail(now)
	}
}

// failStaleTail reports an overdue uncovered tail with every cause it can have,
// so the benign ones (a crashed writer, failing checkpoint writes, an earlier
// copy of a live log) are findable from the message alone.
func (t *cpTracker) failStaleTail(now time.Time) {
	t.fail("%d record(s) after the last checkpoint (seq %d, %s, signed %s) are still uncovered at %s, although that checkpoint "+
		"promises the next one within %s (overdue after %s, with %s grace): a healthy writer would have checkpointed them by now. "+
		"Either later checkpoints were removed (the records after seq %d may have been rewritten), or the writer stopped uncleanly "+
		"(crashed or killed) and has not restarted (its startup checkpoint covers them), or its checkpoint writes are failing "+
		"(audit_checkpoint_failures_total). For a copy of a live log taken earlier, accept the tail explicitly with --accept-stale-tail",
		t.since, t.rep.LastSeq, t.rep.LastFile, t.rep.LastTime.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339),
		t.rep.Period, t.overdue.UTC().Format(time.RFC3339), CheckpointGrace, t.rep.LastSeq)
}
