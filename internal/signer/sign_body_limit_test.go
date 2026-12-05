package signer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestRemoteSurfacesBodyTooLarge: an oversized request reaches the caller as
// the signer's 413 message (naming the limit), not an opaque "invalid request".
func TestRemoteSurfacesBodyTooLarge(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := ReadSignRequest(w, r); ok {
			http.Error(w, "unexpectedly read", http.StatusTeapot)
		}
	}))
	defer srv.Close()
	_, err := NewRemote(srv.URL, nil, 5*time.Second).SignIntent(context.Background(),
		Intent{Host: "web", Role: RoleTarget, Purpose: PurposeOneshot, Command: strings.Repeat("a", MaxSignBodyBytes+1)})
	if err == nil || !strings.Contains(err.Error(), "413") || !strings.Contains(err.Error(), "limit is") {
		t.Fatalf("err = %v, want a 413 naming the limit", err)
	}
}

// TestMarshalSignRequestDoesNotEscapeHTML: a command dense in <, > and & costs
// one byte per character on the wire from our own clients.
func TestMarshalSignRequestDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()
	b, err := marshalSignRequest(WireRequest{Command: "a >/dev/null 2>&1 && b"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `\u00`) {
		t.Errorf("request is HTML-escaped: %s", b)
	}
}
