package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/luisgf/infrabroker/internal/auth"
)

// pqTransport turns tr into the transport of a cluster with require_pq_kex: it
// offers only the post-quantum hybrids (auth.PQKeyExchanges) over TLS 1.3, and
// does the handshake itself (dialPQ) so that a refused handshake is reported
// as the requirement not being met (*PQKexError) instead of an anonymous
// transport error. Under GODEBUG=tlsmlkem=0 the hybrids are disabled and there
// is nothing to offer, so it fails closed with an error naming the setting,
// like auth.ClientTLSConfig (#877).
func pqTransport(tr *http.Transport, pool *x509.CertPool) error {
	if auth.TLSMLKEMDisabled() {
		return errors.New("k8s: this cluster requires a post-quantum key exchange (require_pq_kex), but GODEBUG sets tlsmlkem=0, which disables it; remove tlsmlkem=0 from the environment")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: auth.PQKeyExchanges()}
	tr.TLSClientConfig = cfg
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialPQ(ctx, cfg, network, addr)
	}
	return nil
}

// dialPQ is the TLS dial the transport would do (TCP connect, then a handshake
// with the dialled host as the server name), split in two so a refused
// handshake can be told from an unreachable server. A certificate that fails
// verification, or a cancelled context, is not a key-exchange problem and
// passes through unchanged.
func dialPQ(ctx context.Context, cfg *tls.Config, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	c := cfg.Clone()
	c.ServerName = host
	tc := tls.Client(raw, c)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		var cve *tls.CertificateVerificationError
		if errors.As(err, &cve) || ctx.Err() != nil {
			return nil, err
		}
		return nil, &PQKexError{cause: err}
	}
	return tc, nil
}

// PQKexError is a TLS handshake that failed on a cluster with require_pq_kex:
// the API server, or a TLS proxy in front of it, did not agree to TLS 1.3 with
// one of the post-quantum hybrids. Error() names the setting and what the
// server needs and carries no address, so it is safe to return to the model;
// AuditDetail adds the underlying TLS error for the operator (#877).
type PQKexError struct {
	cause error
}

func (e *PQKexError) Error() string {
	return "TLS handshake failed: this cluster requires a post-quantum key exchange (require_pq_kex), " +
		"so the API server and any TLS proxy in front of it must offer TLS 1.3 with " + pqKexNames() +
		" (an API server built with Go >= 1.24, Kubernetes >= 1.33, does by default)"
}

// Unwrap returns the underlying handshake error.
func (e *PQKexError) Unwrap() error { return e.cause }

// pqKexNames lists the hybrids a require_pq_kex client offers, for its errors.
func pqKexNames() string {
	ids := auth.PQKeyExchanges()
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.String()
	}
	return "one of " + strings.Join(names, ", ")
}

// AuditDetail returns the operator-side text of an error from a Client call: a
// StatusError's unredacted message, a PQKexError with the underlying TLS error
// appended, or err.Error() otherwise. It is for audit records and logs only;
// the model gets err.Error().
func AuditDetail(err error) string {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Detail()
	}
	var pe *PQKexError
	if errors.As(err, &pe) {
		return err.Error() + " (" + pe.cause.Error() + ")"
	}
	return err.Error()
}

// tlsKex describes the key exchange of a TLS connection for the audit field
// tls_kex: the group name (X25519MLKEM768 for the post-quantum hybrid, X25519
// for a classical exchange), followed by the protocol version when it is older
// than TLS 1.3, which has no post-quantum exchange at all, e.g.
// "X25519 (TLS 1.2)". Empty when there was no TLS connection.
func tlsKex(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	name := "unknown"
	if cs.CurveID != 0 {
		name = cs.CurveID.String()
	}
	if cs.Version != tls.VersionTLS13 {
		name += " (" + tls.VersionName(cs.Version) + ")"
	}
	return name
}
