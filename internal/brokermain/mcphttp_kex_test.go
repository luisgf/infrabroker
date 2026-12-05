package brokermain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// TestTokenSubjectIsTheValidatedBearerSubject pins the identity the MCP HTTP
// frontend reports a classical TLS key exchange for (#878): the subject of the
// token RequireBearerToken validated, and nothing for a request it rejected, so
// an unauthenticated caller cannot mint identities.
func TestTokenSubjectIsTheValidatedBearerSubject(t *testing.T) {
	t.Parallel()
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if token != "good" {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: "alice", Expiration: time.Now().Add(time.Hour)}, nil
	}
	var seen []string
	h := auth.RequireBearerToken(verify, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = append(seen, tokenSubject(r))
	}))
	for _, tc := range []struct {
		token string
		want  int
	}{{"good", 1}, {"bad", 1}} {
		token, want := tc.token, tc.want
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(httptest.NewRecorder(), req)
		if len(seen) != want {
			t.Fatalf("token %q: handler ran %d times in total, want %d", token, len(seen), want)
		}
	}
	if len(seen) != 1 || seen[0] != "alice" {
		t.Fatalf("tokenSubject = %q, want [alice]", seen)
	}
	if got := tokenSubject(httptest.NewRequest(http.MethodGet, "/", nil)); got != "" {
		t.Fatalf("tokenSubject without a token = %q, want empty", got)
	}
}
