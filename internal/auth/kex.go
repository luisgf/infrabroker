package auth

import (
	"crypto/tls"
	"log"
	"net/http"
	"slices"
	"sync"
)

// maxKexIdentities bounds the identities a KexReporter remembers. mTLS
// identities are certificate CNs issued by our CA and OIDC subjects come from
// a validated token, so the real number is small; the cap only matters for a
// misconfigured CA or a flood of distinct valid identities, which must not grow
// the map or the log without limit.
const maxKexIdentities = 1024

// KexReporter reports, once per caller identity and per process, that the
// identity negotiated a classical (non-ML-KEM) TLS key exchange, so an operator
// can tell which callers are still exposed to record-now-decrypt-later (#878).
// It records nothing for callers that negotiate a hybrid, and nothing per
// request. The servers keep accepting classical clients on purpose (#865); this
// only makes them visible.
type KexReporter struct {
	server string
	logf   func(format string, args ...any)

	mu      sync.Mutex
	seen    map[string]struct{} // identities already reported (len <= maxKexIdentities)
	fullLog bool                // the "table full" notice was already logged
}

// NewKexReporter returns a reporter that tags its log lines with server (for
// example "signer").
func NewKexReporter(server string) *KexReporter {
	return &KexReporter{server: server, logf: log.Printf, seen: make(map[string]struct{})}
}

// isClassical reports whether cs carries a known, non-hybrid key exchange.
// The zero group (unknown) is not classical.
func isClassical(cs *tls.ConnectionState) bool {
	return cs != nil && cs.CurveID != 0 && !slices.Contains(pqKeyExchanges, cs.CurveID)
}

// Observe records the key exchange negotiated by identity. Unknown groups and
// hybrids are ignored; a classical one is logged the first time the identity is
// seen. Once maxKexIdentities identities have been reported, new ones are
// dropped after a single notice.
func (k *KexReporter) Observe(identity string, cs *tls.ConnectionState) {
	if identity == "" || !isClassical(cs) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.seen[identity]; ok {
		return
	}
	if len(k.seen) >= maxKexIdentities {
		if !k.fullLog {
			k.fullLog = true
			k.logf("warning: %s: more than %d distinct callers negotiated a classical TLS key exchange; no further callers are reported", k.server, maxKexIdentities)
		}
		return
	}
	k.seen[identity] = struct{}{}
	k.logf("warning: %s: caller %q negotiated the classical TLS key exchange %s, not a post-quantum hybrid; its traffic is exposed to record-now-decrypt-later until its TLS stack supports ML-KEM (require_pq_tls refuses such callers) (#878)", k.server, identity, cs.CurveID)
}

// Middleware wraps next, calling Observe with the identity that identify
// returns for the request ("" skips it). identify only runs for classical
// handshakes and must only return identities the server has authenticated: an
// unauthenticated caller must not be able to mint identities.
func (k *KexReporter) Middleware(identify func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isClassical(r.TLS) {
			k.Observe(identify(r), r.TLS)
		}
		next.ServeHTTP(w, r)
	})
}

// CallerCNIdentity is the Middleware identity for the mTLS servers: the CN of
// the verified client certificate ("" when it is not a valid caller identity).
func CallerCNIdentity(r *http.Request) string {
	cn, err := CallerCN(r)
	if err != nil {
		return ""
	}
	return cn
}
