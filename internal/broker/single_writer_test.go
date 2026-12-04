package broker

import (
	"errors"
	"testing"

	"github.com/luisgf/infrabroker/internal/instancelock"
	"github.com/luisgf/infrabroker/internal/redact"
)

// TestSecondBrokerOnSameAuditLogIsRefused (#860): two brokers on one
// audit_log — e.g. two stdio MCP clients started on the same config — would
// interleave two hash chains into one file, so the second is refused until
// the first closes.
func TestSecondBrokerOnSameAuditLogIsRefused(t *testing.T) {
	cfg := redactEngineConfig(t, nil)
	e1, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := NewEngine(cfg); !errors.Is(err, instancelock.ErrHeld) {
		t.Fatalf("a second broker on the same audit_log must be refused, got %v", err)
	}
	if err := e1.Close(); err != nil {
		t.Fatal(err)
	}
	e2, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("Close must release the audit log lock: %v", err)
	}
	e2.Close()
}

// TestFailedEngineReleasesAuditLock: a startup error after the audit log is
// open (here, an invalid redact pattern) must not leave the lock held.
func TestFailedEngineReleasesAuditLock(t *testing.T) {
	cfg := redactEngineConfig(t, &redact.Config{Patterns: []redact.Pattern{{Name: "bad", Regex: `(`}}})
	if _, err := NewEngine(cfg); err == nil {
		t.Fatal("an invalid redact pattern must fail NewEngine")
	}
	l, err := instancelock.Acquire(cfg.AuditLog)
	if err != nil {
		t.Fatalf("a failed NewEngine must release the audit log lock: %v", err)
	}
	l.Release()
}
