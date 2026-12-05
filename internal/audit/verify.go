package audit

// This file is the verification counterpart to Append: the same package that
// produces chained, signed entries also verifies them, so canonicalization
// order, the prev_hash chain, cross-segment linkage after rotation, and
// trailing-corruption detection are defined exactly once. A change to Append
// that would break verification must fail a test in this package, not surface
// later in broker-ctl on an operator's machine. cmd/broker-ctl is a thin
// consumer of the functions below.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// isBlankLine reports whether an audit log line carries no record: empty or
// whitespace only. It is the single definition every reader shares —
// restoreChain, Verify/VerifyEntries, FileBounds and TrailingCorruption — so
// they cannot disagree about such a line (#677). Before, startup refused to
// start and Verify reported it malformed, while `audit repair` called it benign
// and found nothing to repair. A blank line is never written by Append and is
// not part of the hash chain (prev_hash covers the previous record line), so
// skipping it hides no entry.
func isBlankLine(b []byte) bool { return len(bytes.TrimSpace(b)) == 0 }

// Verify checks sequence monotonicity, the prev_hash chain and, when pub is
// non-nil, the Ed25519 signature of every entry read from r and that its line
// is byte-identical to what Append writes (isCanonicalLine). The first line's
// prev_hash is treated as the chain seed: after log rotation the first entry of
// a file carries the hash of the last entry of the previous file, so any seed
// value is accepted and continuity is verified from there. Each problem is
// reported through reportf; returns (entries read, errors).
func Verify(r io.Reader, pub ed25519.PublicKey, reportf func(format string, args ...any)) (total, errs int) {
	total, _, errs = verify(r, pub, reportf, nil, nil)
	return total, errs
}

// VerifyEntries runs exactly the checks of Verify and additionally returns the
// entries that passed every one of them: well-formed, in sequence, chained to
// the previous line and — when pub is non-nil — validly signed. skipped is the
// number of non-empty lines that were NOT returned (malformed JSON or failing a
// check). A consumer that mines a log of unknown provenance (broker-ctl policy
// recommend, #454) uses it so a tampered or malformed line is dropped and
// counted instead of silently feeding the analysis. Note that a line edited in
// place breaks its own signature and the NEXT line's prev_hash: with pub both
// are skipped; without pub only the next line is, so signature verification is
// what actually catches content tampering.
func VerifyEntries(r io.Reader, pub ed25519.PublicKey, reportf func(format string, args ...any)) (ok []Entry, skipped, errs int) {
	total, malformed, errs := verify(r, pub, reportf, func(e Entry) { ok = append(ok, e) }, nil)
	return ok, total + malformed - len(ok), errs
}

// verify is the shared loop behind Verify and VerifyEntries. keep (optional) is
// called with every entry that passed all checks. observe (optional) is called
// with the seq and line hash of every parsed entry, in order: the checkpoint
// verifier uses it to place checkpoints on the chain. total counts parsed
// entries, malformed the lines that did not parse.
func verify(r io.Reader, pub ed25519.PublicKey, reportf func(format string, args ...any), keep func(Entry), observe func(seq uint64, hash string)) (total, malformed, errs int) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, readerBufferSize), readerBufferSize)

	var prevHash string
	var prevSeq uint64
	first := true

	for sc.Scan() {
		rawLine := sc.Bytes()
		if isBlankLine(rawLine) {
			continue
		}
		// Copy before next Scan() invalidates the buffer.
		line := make([]byte, len(rawLine))
		copy(line, rawLine)

		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			reportf("malformed JSON: %v", err)
			errs++
			malformed++
			continue
		}
		total++
		good := true

		// 1. Sequence monotonicity.
		if !first && e.Seq != prevSeq+1 {
			reportf("seq %d — expected %d (gap or reorder)", e.Seq, prevSeq+1)
			errs++
			good = false
		}

		// 2. Hash chain: prev_hash of entry N must equal SHA-256 of raw line N-1.
		if !first && e.PrevHash != prevHash {
			reportf("seq %d — prev_hash mismatch\n  expected: %s\n  got:      %s",
				e.Seq, prevHash, e.PrevHash)
			errs++
			good = false
		}

		// 3. Ed25519 signature and canonical bytes (optional).
		if pub != nil {
			if err := VerifyEntry(e, pub); err != nil {
				reportf("seq %d — %v", e.Seq, err)
				errs++
				good = false
			} else if !isCanonicalLine(line, e) {
				reportf("seq %d — non-canonical record bytes (the line was rewritten)", e.Seq)
				errs++
				good = false
			}
		}
		if good && keep != nil {
			keep(e)
		}

		sum := sha256.Sum256(line)
		prevHash = hex.EncodeToString(sum[:])
		prevSeq = e.Seq
		first = false
		if observe != nil {
			observe(e.Seq, prevHash)
		}
	}
	if err := sc.Err(); err != nil {
		reportf("read error: %v", err)
		errs++
	}
	return total, malformed, errs
}

// isCanonicalLine reports whether line is byte-identical to json.Marshal(e) —
// exactly the line Append writes (minus the newline the scanner strips). The
// signature covers the re-marshalled entry, not the raw line, and a line's raw
// bytes are otherwise protected only by the NEXT entry's prev_hash: the newest
// record has none, and after a restart restoreChain hashes whatever bytes are
// there into the chain. Without this check a writer without the seed could
// rewrite a record so it parses to the same Entry (an unknown member, an
// earlier duplicate key — Go's decoder is last-wins and ignores unknown fields,
// a first-wins SIEM parser is not) while the signature stays valid (#817).
//
// The Sig value is malleable on its own: the base64 decoder ignores CR/LF and
// the unused trailing bits, so other spellings decode to the same signature and
// re-marshal to themselves. It must therefore also be the standard encoding of
// the bytes it decodes to, which is what Append writes.
//
// It costs nothing for legitimately written lines: a valid signature already
// requires json.Marshal(e with Sig="") to reproduce the signed payload byte for
// byte, and the full line differs from it only in the Sig value, which Append
// writes as standard base64 (no characters JSON escapes). It is only meaningful
// once the signature has verified, which is how verify uses it.
func isCanonicalLine(line []byte, e Entry) bool {
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil || e.Sig != base64.StdEncoding.EncodeToString(sig) {
		return false
	}
	canonical, err := json.Marshal(e)
	return err == nil && bytes.Equal(line, canonical)
}

// VerifyEntry checks the Ed25519 signature of a single entry against pub. The
// canonical payload is the entry re-marshaled with Sig="" — byte-for-byte what
// Append signs — so producer and verifier share one canonicalization and cannot
// drift: a signed field added to Entry is covered here automatically. Returns
// nil when the signature is valid.
func VerifyEntry(e Entry, pub ed25519.PublicKey) error {
	sigBytes, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return fmt.Errorf("invalid sig encoding: %v", err)
	}
	e.Sig = ""
	payload, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal for sig check: %v", err)
	}
	if !ed25519.Verify(pub, payload, sigBytes) {
		return errors.New("signature invalid")
	}
	return nil
}

// VerifySegments verifies the complete audit chain across rotated segments.
// Each segment is checked internally with Verify, and consecutive segments are
// cross-linked: segment[N]'s first prev_hash must equal SHA-256 of
// segment[N-1]'s last line, and the earliest segment must begin at genesis
// (prev_hash=""). This makes dropping/truncating/reordering a whole rotated
// segment detectable — the guarantee THREAT_MODEL.md states for rotation, which
// single-file verification cannot deliver (it accepts the first prev_hash as an
// unchecked seed).
func VerifySegments(logPath string, pub ed25519.PublicKey, reportf func(string, ...any)) (total, errs int) {
	return verifySegments(logPath, pub, reportf, nil)
}

// verifySegments is VerifySegments with an optional per-line observer (see
// verify), called with the segment path, for the checkpoint verifier.
func verifySegments(logPath string, pub ed25519.PublicKey, reportf func(string, ...any), observe func(seg string, seq uint64, hash string)) (total, errs int) {
	segments, err := discoverSegments(logPath)
	if err != nil {
		reportf("discovering audit segments: %v", err)
		return 0, 1
	}
	if len(segments) == 0 {
		reportf("no audit segments found for %q", logPath)
		return 0, 1
	}
	prevLast := ""
	for i, seg := range segments {
		f, err := os.Open(seg)
		if err != nil {
			reportf("%s: open: %v", seg, err)
			errs++
			continue
		}
		var obs func(uint64, string)
		if observe != nil {
			obs = func(seq uint64, hash string) { observe(seg, seq, hash) }
		}
		t, _, e := verify(f, pub, func(format string, args ...any) {
			reportf(seg+": "+format, args...)
		}, nil, obs)
		f.Close()
		total += t
		errs += e

		firstPrev, lastHash, berr := FileBounds(seg)
		if berr != nil {
			if seg == logPath && errors.Is(berr, ErrEmptySegment) {
				// Only the ACTIVE file may legitimately be empty: Open creates it
				// empty on a fresh install, and a crash exactly at the rotation
				// boundary leaves it empty until the next Append (restoreChain
				// seeds the chain from the newest rotated segment, #279). It has
				// no bounds to link, so prevLast simply carries over; it is not a
				// broken segment and must not fail the documented post-install
				// `audit verify --all` on a correct deployment (#582). A rotated
				// segment can never be empty — rotation only happens after
				// writing — so for those the error stands.
				continue
			}
			reportf("%s: %v", seg, berr)
			errs++
			continue
		}
		switch {
		case i == 0 && firstPrev != "":
			reportf("%s: earliest segment does not start at genesis (prev_hash=%s); an earlier segment is missing or was pruned", seg, firstPrev)
			errs++
		case i > 0 && firstPrev != prevLast:
			reportf("%s: first prev_hash does not link to the previous segment\n  expected: %s\n  got:      %s\n  (a rotated segment was dropped, truncated, replaced, or reordered)", seg, prevLast, firstPrev)
			errs++
		}
		prevLast = lastHash
	}
	return total, errs
}

// discoverSegments returns the rotated segments of logPath followed by the
// active file, sorted oldest→newest. Ordering is by (timestamp, numeric .<n>):
// the timestamp suffix is fixed-width so it sorts chronologically as a string,
// but the ".<n>" same-second disambiguator must be compared NUMERICALLY —
// sort.Strings would put ".10" before ".2" and make VerifySegments compare
// cross-segment linkage in the wrong order, falsely reporting an intact chain
// as broken once ten or more segments land in one second (#272). Only true
// rotation segments are included, recognised by isRotatedSegment (single-sourced
// with what maybeRotate/rotatedSegmentPath write). This deliberately excludes
// sibling files that share the "<logPath>." glob prefix but are NOT segments,
// notably the `audit repair` quarantine file (<logPath>.corrupt-<ts>), whose
// quarantined bytes are malformed by definition and would otherwise make
// `verify --all` falsely report a repaired chain broken.
//
// Candidates come from a directory listing matched by literal name prefix, not
// filepath.Glob: the operator-chosen audit_log path is not a pattern, and a glob
// metacharacter in it ('[' is a syntax error, '*'/'?'/'[a]' match other files)
// must neither fail Open on a fresh install nor pull in another log's files
// (#676). A missing directory means no segments; any other listing error is
// returned (the chain head cannot be known without it).
func discoverSegments(logPath string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Dir(logPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	prefix := logPath + "."
	namePrefix := filepath.Base(logPath) + "."
	var files []string
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, namePrefix) && isRotatedSegment(name[len(namePrefix):]) {
			files = append(files, prefix+name[len(namePrefix):])
		}
	}
	sort.Slice(files, func(i, j int) bool {
		ti, ni := segmentOrder(prefix, files[i])
		tj, nj := segmentOrder(prefix, files[j])
		if ti != tj {
			return ti < tj
		}
		return ni < nj
	})
	if _, err := os.Stat(logPath); err == nil {
		files = append(files, logPath)
	}
	return files, nil
}

// segmentOrder returns the sort key for a rotated segment path: its fixed-width
// timestamp suffix (lexicographic == chronological) and the numeric same-second
// disambiguator (.<n>, 0 when absent). isRotatedSegment has already guaranteed
// the shape, so the digits parse; a defensive parse failure sorts as 0.
func segmentOrder(prefix, path string) (ts string, n int) {
	suffix := strings.TrimPrefix(path, prefix)
	ts = suffix
	if i := strings.IndexByte(suffix, '.'); i >= 0 {
		ts = suffix[:i]
		n, _ = strconv.Atoi(suffix[i+1:])
	}
	return ts, n
}

// ErrEmptySegment is returned by FileBounds when the segment holds no entry
// (no non-empty line). Callers distinguish it with errors.Is: VerifySegments
// tolerates it for the active file only, seedFromRotatedSegments treats it as
// fatal because a rotated segment is never empty.
var ErrEmptySegment = errors.New("empty segment")

// FileBounds returns the prev_hash of the first entry and the SHA-256 of the
// last raw line of an audit segment, used to verify cross-segment linkage.
// An entry-less file returns ErrEmptySegment.
func FileBounds(path string) (firstPrevHash, lastHash string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, readerBufferSize), readerBufferSize)
	first := true
	for sc.Scan() {
		b := sc.Bytes()
		if isBlankLine(b) {
			continue
		}
		line := make([]byte, len(b))
		copy(line, b)
		if first {
			var e Entry
			if err := json.Unmarshal(line, &e); err != nil {
				return "", "", fmt.Errorf("parsing first entry: %w", err)
			}
			firstPrevHash = e.PrevHash
			first = false
		}
		sum := sha256.Sum256(line)
		lastHash = hex.EncodeToString(sum[:])
	}
	if err := sc.Err(); err != nil {
		return "", "", fmt.Errorf("scanning: %w", err)
	}
	if first {
		return "", "", ErrEmptySegment
	}
	return firstPrevHash, lastHash, nil
}

// TrailingCorruption scans an audit log for a corrupt/truncated trailing record.
// It returns the byte offset up to which the log is clean (records parse and are
// newline-terminated), the last good seq, the count of well-formed records in
// that prefix, the corrupt trailing bytes, and whether a well-formed record
// appears AFTER a malformed one (middle corruption — unsafe to truncate, and not
// the startup-brick case since restoreChain reads the last line). Blank lines
// are benign and skipped. A complete final record with no trailing newline (the
// #14 case, which restoreChain already repairs) is treated as clean.
func TrailingCorruption(data []byte) (cleanEnd int, lastGoodSeq uint64, goodCount int, corruptTail []byte, middleCorruption bool) {
	offset := 0
	sawBad := false
	for offset < len(data) {
		rest := data[offset:]
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		var lineLen int
		if nl < 0 {
			line, lineLen = rest, len(rest)
		} else {
			line, lineLen = rest[:nl], nl+1
		}
		if isBlankLine(line) {
			offset += lineLen // blank line: harmless
			continue
		}
		trimmed := bytes.TrimRight(line, "\r")
		var e Entry
		if json.Unmarshal(trimmed, &e) == nil {
			if sawBad {
				middleCorruption = true
			} else {
				cleanEnd = offset + lineLen
				lastGoodSeq = e.Seq
				goodCount++
			}
		} else {
			sawBad = true
		}
		offset += lineLen
	}
	if sawBad && !middleCorruption {
		corruptTail = data[cleanEnd:]
	}
	return
}
