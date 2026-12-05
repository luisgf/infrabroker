package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/luisgf/infrabroker/internal/ca"
	"github.com/luisgf/infrabroker/internal/signer"
)

func rawSignRequest(cn string, body []byte) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/sign", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: cn}}},
	}
	return req
}

// TestHandleSignBodyLimit (#885): a command of the broker's maximum length
// (signer.SignCommandLen) in the worst case for Go's JSON encoder (every byte
// escaped to six) reaches policy evaluation, so it is answered by the policy
// (403, unknown host) and not by the body limit; a body one byte over the limit
// is 413 with a message naming the limit, never the old bare "invalid request".
func TestHandleSignBodyLimit(t *testing.T) {
	t.Parallel()
	srv := &server{freezes: signer.NewFreezeStore(), audit: testAudit(t),
		local: signer.NewLocal(newFailingCA(t), nil, time.Minute)}

	_, pub, err := ca.GenerateEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	worst, err := json.Marshal(signer.WireRequest{
		Host: "ghost", Role: signer.RoleTarget, Purpose: signer.PurposeOneshot,
		Command:   strings.Repeat("<", signer.SignCommandLen),
		PublicKey: string(ssh.MarshalAuthorizedKey(pub)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(worst) <= 6*signer.SignCommandLen {
		t.Fatalf("test premise: worst-case body is %d bytes, expected an escaped command to take 6 per byte", len(worst))
	}
	rec := httptest.NewRecorder()
	srv.handleSign(rec, rawSignRequest("broker-1", worst))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("worst-case escaped %d-byte command (%d-byte body): status %d, want 403 from policy (body %q)",
			signer.SignCommandLen, len(worst), rec.Code, rec.Body.String())
	}

	// Exactly at the limit still parses; one byte more is refused.
	pad := func(total int) []byte {
		head, tail := `{"host":"ghost","command":"`, `"}`
		return []byte(head + strings.Repeat("a", total-len(head)-len(tail)) + tail)
	}
	rec = httptest.NewRecorder()
	srv.handleSign(rec, rawSignRequest("broker-1", pad(signer.MaxSignBodyBytes)))
	if rec.Code == http.StatusRequestEntityTooLarge || strings.Contains(rec.Body.String(), "invalid request") { // 400 "invalid pubkey" means it was read
		t.Fatalf("a body of exactly MaxSignBodyBytes must be read: status %d (%q)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.handleSign(rec, rawSignRequest("broker-1", pad(signer.MaxSignBodyBytes+1)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("one byte over the limit: status %d, want 413", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "too large") || !strings.Contains(body, strconv.Itoa(signer.MaxSignBodyBytes)) {
		t.Errorf("413 body must name the limit, got %q", body)
	}
}
