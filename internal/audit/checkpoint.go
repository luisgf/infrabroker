package audit

// Hybrid checkpoints (#866). Every record of the chain is Ed25519-signed, and an
// attacker who can forge Ed25519 (a future quantum computer, given the public
// key) can rewrite any suffix of the chain and re-sign it: the SHA-256 links do
// not stop that. A checkpoint is a small record over the chain head
// {seq, hash of that record's line} signed with BOTH Ed25519 and ML-DSA-65, and
// it is valid only if both signatures verify. Because the chain is hash-linked,
// one checkpoint commits to every record up to its head, so the large ML-DSA
// signature is paid once per checkpoint, not once per record.
//
// Checkpoints live in a sidecar next to the log, <log>.checkpoints, one JSON
// object per line, and the sidecar follows its segment on rotation
// (<log>.<timestamp>.checkpoints). The log lines themselves are unchanged, so
// every existing verifier and every existing log keep working.
//
// They are emitted when the service starts on a non-empty log (or after the
// first record of a run on an empty one), every `every` records, every `period`
// when records were written since the last one, before a rotation, and on Close.
// Each carries `every`, the most records the writer lets pass between two
// checkpoints, under both signatures, so the verifier can tell a checkpoint
// that was removed from one that was never due.

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/luisgf/infrabroker/internal/monitor"
	"github.com/luisgf/infrabroker/internal/pqsig"
)

// CheckpointSuffix is appended to a log or rotated-segment path to name its
// checkpoint sidecar. It never parses as a rotation timestamp, so segment
// discovery does not mistake a sidecar for a segment.
const CheckpointSuffix = ".checkpoints"

// Defaults for the checkpoint cadence when the service config leaves it unset.
const (
	DefaultCheckpointEntries = 1000
	DefaultCheckpointPeriod  = 15 * time.Minute
)

// checkpointDomain separates the checkpoint signatures from every other
// signature made with the same keys: an audit record's Ed25519 signature covers
// a JSON object (it starts with '{'), and the sealed-exec envelope has its own
// prefix, so no signed blob can verify as another kind.
const checkpointDomain = "infrabroker-audit-checkpoint-v1\x00"

// checkpointType and checkpointVersion identify a sidecar line.
const (
	checkpointType    = "audit_checkpoint"
	checkpointVersion = 1
)

// Checkpoint is one line of a checkpoint sidecar.
type Checkpoint struct {
	Type    string    `json:"type"` // always "audit_checkpoint"
	Version int       `json:"v"`    // format version (1)
	Seq     uint64    `json:"seq"`  // seq of the covered record (per file, like Entry.Seq)
	Head    string    `json:"head"` // hex SHA-256 of that record's line: the chain head
	Time    time.Time `json:"time"` // when the checkpoint was signed
	Every   int       `json:"every"`
	Reason  string    `json:"reason"` // startup | entries | interval | rotation | shutdown

	Ed25519 string `json:"ed25519_sig"` // base64, over signedBytes
	MLDSA65 string `json:"mldsa65_sig"` // base64, over the same bytes
}

// signedBytes is what both signatures cover: the domain prefix followed by every
// field, each length-prefixed so the encoding is injective.
func (c Checkpoint) signedBytes() []byte {
	var b bytes.Buffer
	b.WriteString(checkpointDomain)
	for _, f := range []string{
		strconv.FormatUint(c.Seq, 10),
		c.Head,
		c.Time.UTC().Format(time.RFC3339Nano),
		strconv.Itoa(c.Every),
		c.Reason,
	} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		b.Write(n[:])
		b.WriteString(f)
	}
	return b.Bytes()
}

// checkpointFailures counts checkpoints that could not be written. The audited
// action is not affected (its record is already durable); the records stay
// Ed25519-only until a later checkpoint succeeds, and `audit verify --pq-key`
// reports the gap.
var checkpointFailures = monitor.GetCounter("audit_checkpoint_failures_total",
	"Hybrid audit checkpoints that could not be written (the records stay Ed25519-only until the next one succeeds).")

// checkpointer is the checkpoint state of a Log; every field is guarded by the
// Log's mu except stop/done, which only Close and the ticker use.
type checkpointer struct {
	pq       *mldsa.PrivateKey
	every    int
	period   time.Duration
	f        *os.File // open sidecar; nil until the first checkpoint of a file
	since    int      // records appended since the last checkpoint
	pending  bool     // the run's first checkpoint waits for its first record
	lastHead string   // head covered by the last checkpoint written
	failing  bool     // the last attempt failed (log once per streak)

	stop     chan struct{}
	stopOnce sync.Once
	done     sync.WaitGroup
}

// EnableCheckpoints turns on hybrid checkpoints for l, signed with the log's
// Ed25519 key and pq. every and period set the cadence (<= 0 picks the
// defaults). Call it right after Open. If the log already holds records it
// writes the first checkpoint now, so an error (an unwritable sidecar) is
// reported at startup rather than discovered by a later verify.
func (l *Log) EnableCheckpoints(pq *mldsa.PrivateKey, every int, period time.Duration) error {
	if pq == nil {
		return errors.New("audit checkpoints: nil ML-DSA key")
	}
	if p := pq.PublicKey().Parameters(); p != pqsig.Params65() {
		return fmt.Errorf("audit checkpoints: the key is %s, want %s", p, pqsig.Params65())
	}
	if every <= 0 {
		every = DefaultCheckpointEntries
	}
	if period <= 0 {
		period = DefaultCheckpointPeriod
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cp != nil {
		return errors.New("audit checkpoints: already enabled")
	}
	cp := &checkpointer{pq: pq, every: every, period: period, stop: make(chan struct{})}
	l.cp = cp
	if l.seq > 0 {
		if err := l.checkpointLocked("startup"); err != nil {
			cp.closeFile()
			l.cp = nil
			return fmt.Errorf("audit checkpoints: %w", err)
		}
	} else {
		// The active file is empty: its first record has no checkpoint to join
		// yet, and one over a head in another file would not belong in this
		// file's sidecar.
		cp.pending = true
	}
	cp.done.Add(1)
	go l.runCheckpointTicker(cp)
	return nil
}

// ConfigureCheckpoints is the startup wiring the signer, the broker and the
// control plane share: with keyPath empty it logs that the log is Ed25519-only
// and changes nothing; otherwise it loads the ML-DSA-65 key and enables
// checkpoints. name labels the log line (e.g. "signer").
func (l *Log) ConfigureCheckpoints(name, keyPath string, every, periodSeconds int) error {
	if keyPath == "" {
		log.Printf("%s: audit_pq_key not set: the audit log is signed with Ed25519 only (no post-quantum checkpoints)", name)
		return nil
	}
	key, err := LoadCheckpointKey(keyPath)
	if err != nil {
		return fmt.Errorf("audit_pq_key: %w", err)
	}
	period := time.Duration(periodSeconds) * time.Second
	if err := l.EnableCheckpoints(key, every, period); err != nil {
		return err
	}
	l.mu.Lock()
	every, period = l.cp.every, l.cp.period
	l.mu.Unlock()
	log.Printf("%s: audit log: hybrid Ed25519 + ML-DSA-65 checkpoints every %d records or %s (%s)",
		name, every, period, l.path+CheckpointSuffix)
	return nil
}

// runCheckpointTicker writes a checkpoint every period while records keep
// arriving, so a quiet log does not leave its newest records Ed25519-only for
// long. Runs until Close closes cp.stop.
func (l *Log) runCheckpointTicker(cp *checkpointer) {
	defer cp.done.Done()
	t := time.NewTicker(cp.period)
	defer t.Stop()
	for {
		select {
		case <-cp.stop:
			return
		case <-t.C:
			l.mu.Lock()
			if l.cp == cp && cp.since > 0 {
				l.tryCheckpointLocked("interval")
			}
			l.mu.Unlock()
		}
	}
}

// stopCheckpoints stops the ticker and waits for it. Called by Close WITHOUT mu
// held (the ticker takes mu).
func (l *Log) stopCheckpoints() {
	l.mu.Lock()
	cp := l.cp
	l.mu.Unlock()
	if cp == nil {
		return
	}
	cp.stopOnce.Do(func() { close(cp.stop) })
	cp.done.Wait()
}

// afterAppendLocked counts a durable record and writes a checkpoint when one is
// due. Must be called under l.mu.
func (l *Log) afterAppendLocked() {
	cp := l.cp
	if cp == nil {
		return
	}
	cp.since++
	switch {
	case cp.pending:
		l.tryCheckpointLocked("startup")
	case cp.since >= cp.every:
		l.tryCheckpointLocked("entries")
	}
}

// tryCheckpointLocked writes a checkpoint and turns a failure into a warning
// and a metric: the records it would have covered are already durable, so the
// audited action is not undone; they stay Ed25519-only and since keeps
// growing, so the next append retries. Must be called under l.mu.
func (l *Log) tryCheckpointLocked(reason string) {
	if err := l.checkpointLocked(reason); err != nil {
		checkpointFailures.Inc()
		if !l.cp.failing {
			log.Printf("warning: audit checkpoint (%s) failed: %v; records stay Ed25519-only until one succeeds", reason, err)
		}
		l.cp.failing = true
		return
	}
	if l.cp.failing {
		log.Printf("audit checkpoints recovered")
		l.cp.failing = false
	}
}

// checkpointLocked signs the current chain head with both keys and appends it
// to the active file's sidecar. The log is fsynced first, so a checkpoint never
// reaches disk ahead of the record it covers. Must be called under l.mu.
func (l *Log) checkpointLocked(reason string) error {
	cp := l.cp
	// A group-commit leader may be fsyncing l.f with mu released; wait for it so
	// the handle stays valid and syncedCount stays monotonic.
	for l.syncing {
		l.syncCond.Wait()
	}
	if l.seq == 0 {
		return nil // the active file has no record yet: nothing to cover
	}
	if l.prevHash == cp.lastHead {
		cp.since, cp.pending = 0, false // already covered
		return nil
	}
	if l.f != nil {
		if err := l.f.Sync(); err != nil {
			return fmt.Errorf("fsync log before checkpoint: %w", err)
		}
		l.syncedCount = l.writeCount
		l.syncCond.Broadcast()
	}
	c := Checkpoint{
		Type: checkpointType, Version: checkpointVersion,
		Seq: l.seq, Head: l.prevHash, Time: time.Now().UTC(),
		Every: cp.every, Reason: reason,
	}
	edSig, pqSig, err := signHybrid(l.signKey, cp.pq, c.signedBytes())
	if err != nil {
		return err
	}
	c.Ed25519 = base64.StdEncoding.EncodeToString(edSig)
	c.MLDSA65 = base64.StdEncoding.EncodeToString(pqSig)
	line, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("serialising checkpoint: %w", err)
	}
	if err := cp.write(l.path+CheckpointSuffix, append(line, '\n')); err != nil {
		return err
	}
	cp.since, cp.pending, cp.lastHead = 0, false, c.Head
	return nil
}

// write appends one line to the sidecar at path and fsyncs it, opening the
// sidecar first if needed. A failed write is rolled back so a later checkpoint
// does not land glued to a fragment.
func (cp *checkpointer) write(path string, line []byte) error {
	if cp.f == nil {
		f, err := openSidecar(path)
		if err != nil {
			return err
		}
		cp.f = f
	}
	pre := int64(-1)
	if fi, err := cp.f.Stat(); err == nil {
		pre = fi.Size()
	}
	n, err := cp.f.Write(line)
	if err == nil && n < len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if n > 0 && pre >= 0 {
			_ = cp.f.Truncate(pre)
		}
		return fmt.Errorf("writing checkpoint: %w", err)
	}
	if err := cp.f.Sync(); err != nil {
		return fmt.Errorf("fsync checkpoint: %w", err)
	}
	return nil
}

// openSidecar opens a checkpoint sidecar for appending (owner-only, like the
// log). A final line without its newline is the fragment of a checkpoint torn
// by a crash: it never carried a complete signature, so it is cut off rather
// than left to glue the next checkpoint into one unparseable line.
func openSidecar(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, auditFileMode)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint sidecar: %w", err)
	}
	torn, data, err := tornTail(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("reading checkpoint sidecar: %w", err)
	}
	if torn {
		keep := int64(bytes.LastIndexByte(data, '\n') + 1)
		if err := f.Truncate(keep); err != nil {
			f.Close()
			return nil, fmt.Errorf("dropping a torn checkpoint line: %w", err)
		}
		log.Printf("warning: %s: dropped a torn final checkpoint line (%d bytes)", path, int64(len(data))-keep)
	}
	return f, nil
}

// tornTail reports whether f's last byte is not a newline and, only then,
// returns the whole content so the caller can find the last complete line.
func tornTail(f *os.File) (bool, []byte, error) {
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return false, nil, err
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
		return false, nil, err
	}
	if last[0] == '\n' {
		return false, nil, nil
	}
	data := make([]byte, fi.Size())
	if _, err := f.ReadAt(data, 0); err != nil {
		return false, nil, err
	}
	return true, data, nil
}

func (cp *checkpointer) closeFile() {
	if cp.f != nil {
		_ = cp.f.Close()
		cp.f = nil
	}
}

// checkpointBeforeRotateLocked runs inside maybeRotate while the old file is
// still the active one: it checkpoints its last record, so a closed segment is
// covered on its own, and closes the sidecar. Must be called under l.mu.
func (l *Log) checkpointBeforeRotateLocked() {
	if l.cp == nil {
		return
	}
	if l.cp.since > 0 {
		l.tryCheckpointLocked("rotation")
	}
	l.cp.closeFile()
}

// moveSidecarAfterRotateLocked runs once the log was renamed to rotPath and
// moves the sidecar along, whether or not checkpoints are enabled now, so a
// sidecar never stays next to a log it does not describe. Must be called under
// l.mu.
func (l *Log) moveSidecarAfterRotateLocked(rotPath string) {
	err := os.Rename(l.path+CheckpointSuffix, rotPath+CheckpointSuffix)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("warning: audit log rotation: could not move the checkpoint sidecar to %s: %v (verify with --all)", rotPath+CheckpointSuffix, err)
	}
}

// adoptInterruptedRotationSidecar finishes a rotation that crashed between
// renaming the log and renaming its sidecar: the active file is then empty or
// absent while <log>.checkpoints still describes the newest rotated segment.
// Only checkpoints over the active file's own records are ever written to that
// sidecar, so with no active record it belongs to the newest segment. Called
// by Open when restoreChain found no active record.
func (l *Log) adoptInterruptedRotationSidecar() {
	active := l.path + CheckpointSuffix
	if _, err := os.Stat(active); err != nil {
		return
	}
	segments, err := discoverSegments(l.path)
	if err != nil {
		return
	}
	newest := ""
	for _, s := range segments {
		if s != l.path {
			newest = s
		}
	}
	if newest == "" {
		return
	}
	dst := newest + CheckpointSuffix
	if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := os.Rename(active, dst); err != nil {
		log.Printf("warning: audit: could not move %s to %s after an interrupted rotation: %v", active, dst, err)
		return
	}
	log.Printf("audit: finished an interrupted rotation: moved %s to %s", active, dst)
}
