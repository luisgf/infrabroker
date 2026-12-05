package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/luisgf/infrabroker/internal/signer"
)

// TestControlPlaneSignBodyLimit (#885): the relay accepts a command of the
// broker's maximum length in the worst JSON-escaped form, hands it intact to
// the signer, and answers a body one byte over the limit with 413 naming it.
func TestControlPlaneSignBodyLimit(t *testing.T) {
	var gotLen int
	sig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wr signer.WireRequest
		if err := json.NewDecoder(r.Body).Decode(&wr); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		gotLen = len(wr.Command)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(signer.WireResponse{Decision: &signer.DecisionInfo{Allowed: true}})
	}))
	defer sig.Close()
	s := testServer(t, sig.URL)

	wr := wireReq(t, strings.Repeat("&", signer.SignCommandLen))
	wr.DryRun = true
	w := httptest.NewRecorder()
	s.handleSign(w, signReq(t, "broker-1", wr)) // json.Marshal in req(): HTML-escaped, 6 bytes per "&"
	if w.Code != http.StatusOK {
		t.Fatalf("worst-case escaped command: status %d, want 200 (%s)", w.Code, w.Body.String())
	}
	if gotLen != signer.SignCommandLen {
		t.Errorf("signer received a %d-byte command, want %d", gotLen, signer.SignCommandLen)
	}

	over := `{"host":"web01","command":"` + strings.Repeat("a", signer.MaxSignBodyBytes+1) + `"}`
	r := httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(over))
	r.TLS = signReq(t, "broker-1", wr).TLS
	w = httptest.NewRecorder()
	s.handleSign(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: status %d, want 413", w.Code)
	}
	if !strings.Contains(w.Body.String(), strconv.Itoa(signer.MaxSignBodyBytes)) {
		t.Errorf("413 body must name the limit, got %q", w.Body.String())
	}
}
