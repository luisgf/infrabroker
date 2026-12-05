package broker

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luisgf/infrabroker/internal/signer"
)

// TestSignBodyLimitCoversMaxInputLen ties the /v1/sign body limit (signer and
// control plane relay, #885) to the broker's command cap, so raising
// MaxInputLen without the limit fails here instead of in production as a
// refused command.
func TestSignBodyLimitCoversMaxInputLen(t *testing.T) {
	t.Parallel()
	if signer.SignCommandLen != MaxInputLen {
		t.Fatalf("signer.SignCommandLen = %d, broker.MaxInputLen = %d: they must be equal", signer.SignCommandLen, MaxInputLen)
	}
	for name, ch := range map[string]string{"html": "<", "control": "\x01", "invalid utf-8": "\xff"} {
		b, err := json.Marshal(signer.WireRequest{Command: strings.Repeat(ch, MaxInputLen)})
		if err != nil {
			t.Fatal(err)
		}
		// What the command adds over an empty one must fit in 6 bytes per input
		// byte, leaving the whole other-fields budget to the other fields.
		one, _ := json.Marshal(signer.WireRequest{Command: "a"})
		if added := len(b) - len(one) + 1; added > 6*MaxInputLen || signer.MaxSignBodyBytes < added+signer.SignOtherFieldsLen {
			t.Errorf("%s: a %d-byte command adds %d bytes to the body; MaxSignBodyBytes (%d) leaves %d for the rest, want %d", name, MaxInputLen, added, signer.MaxSignBodyBytes, signer.MaxSignBodyBytes-added, signer.SignOtherFieldsLen)
		}
	}
}
