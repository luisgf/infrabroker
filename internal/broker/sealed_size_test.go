package broker

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/sealed"
	"github.com/luisgf/infrabroker/internal/signer"
)

// TestLongestCommandFitsAV2Envelope ties the sealed-exec size budget (#867) to
// the broker's own command cap: a command as long as the broker accepts
// (MaxInputLen), elevated with sudo the way the signer wraps it, still fits a
// v2 envelope — the hybrid signature's ~4.5 KiB does not lower the limit a
// user can hit with an ordinary command. If MaxInputLen grows, this fails and
// the limit must be documented (docs/OPERATIONS.md § 2.2) or the transport
// rethought.
func TestLongestCommandFitsAV2Envelope(t *testing.T) {
	t.Parallel()
	ed, err := sealed.KeyFromSeed(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqsig.KeyFromSeed(bytes.Repeat([]byte{2}, pqsig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	host := strings.Repeat("h", 64)
	line := "echo \"$HOME\" > /tmp/out && ls -la /var/log | grep -v '^total' >> /tmp/out\n"
	for name, cmd := range map[string]string{
		"plain":        strings.Repeat("a", MaxInputLen),
		"shell script": strings.Repeat(line, MaxInputLen/len(line)),
	} {
		elevated := signer.BuildElevatedCommand("sudo -n -u appuser", cmd)
		wire, err := sealed.SignV2(ed, ml, host, elevated, sealed.DefaultTTL, time.Now())
		if err != nil {
			t.Errorf("%s: a %d-byte command must fit a v2 envelope: %v", name, len(cmd), err)
			continue
		}
		t.Logf("%s: %d-byte command (%d elevated) -> %d-byte v2 envelope (limit %d)",
			name, len(cmd), len(elevated), len(wire), sealed.MaxWireLen)
	}
}
