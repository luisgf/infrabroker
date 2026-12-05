// Package auth builds the TLS configuration for the broker: it requires a
// client certificate (mTLS) signed by a trusted CA. This ensures only
// authorised agents can request executions, and the client CN is associated
// with each audit entry (caller non-repudiation).
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"unicode"
)

// pqKeyExchanges are the post-quantum hybrid key exchanges (ML-KEM plus a
// classical ECDH) that crypto/tls implements. Recorded TLS traffic protected
// by one of them cannot be decrypted later by a quantum adversary. All three
// are listed so a FIPS-mode build, which excludes X25519, still has one
// (#865).
var pqKeyExchanges = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// The server configs below deliberately leave CurvePreferences unset. Go's
// default list prefers X25519MLKEM768, so every client that supports a hybrid
// (all of ours, through ClientTLSConfig) negotiates one, while third-party
// clients with an older TLS stack (curl on OpenSSL < 3.5, agents calling the
// broker's mTLS frontend) can still connect classically. Setting
// CurvePreferences on a server, or GODEBUG=tlsmlkem=0, would silently drop the
// hybrid for every client that is not ours; tests pin the default (#865).
// Both server configs log a warning when the process runs with tlsmlkem=0.
//
// RequirePQKex is the opt-in for deployments where every client is known to
// support a hybrid: it sets the server's CurvePreferences to pqKeyExchanges.
// KexReporter (kex.go) makes the callers that still negotiate a classical
// exchange visible, so an operator can tell when that is safe (#878).

// ServerOption customises a server TLS config.
type ServerOption func(*tls.Config) error

// RequirePQKex makes the server accept only the post-quantum hybrids: a client
// that offers none fails the handshake. With require false it is a no-op, so
// callers can pass the config value straight through. Like ClientTLSConfig it
// refuses GODEBUG=tlsmlkem=0, which leaves nothing to offer, with an error
// naming the setting (require_pq_tls in the server configs).
func RequirePQKex(require bool) ServerOption {
	return func(c *tls.Config) error {
		if !require {
			return nil
		}
		if tlsMLKEMDisabled() {
			return errRequirePQNeedsMLKEM
		}
		c.CurvePreferences = slices.Clone(pqKeyExchanges)
		return nil
	}
}

// PQRequirement is require_pq_tls as a value a running server reads on every
// handshake, so a configuration reload can turn the requirement on or off for
// new connections without touching the listener (#886). The zero value is "not
// required". Connections already established keep the key exchange they
// negotiated.
type PQRequirement struct{ on atomic.Bool }

// Check reports whether require can be applied, without applying it. It is the
// same refusal RequirePQKex makes: GODEBUG=tlsmlkem=0 leaves nothing to offer.
// A reload calls it before swapping anything so a refused value leaves the
// previous configuration in force.
func (r *PQRequirement) Check(require bool) error {
	if require && tlsMLKEMDisabled() {
		return errRequirePQNeedsMLKEM
	}
	return nil
}

// Set applies require for the handshakes that start after it returns.
func (r *PQRequirement) Set(require bool) error {
	if err := r.Check(require); err != nil {
		return err
	}
	r.on.Store(require)
	return nil
}

// Required reports the requirement currently in force.
func (r *PQRequirement) Required() bool { return r.on.Load() }

var errRequirePQNeedsMLKEM = fmt.Errorf("require_pq_tls is set but GODEBUG sets tlsmlkem=0, which disables the post-quantum key exchange it requires; remove tlsmlkem=0 from the environment or unset require_pq_tls (#878)")

// RequirePQKexLive is RequirePQKex driven by r instead of a fixed value: while
// r.Required() is true a handshake is served by a copy of the config that
// offers only the ML-KEM hybrids, otherwise by the config itself, which is
// exactly what a server without the option runs. The copy carries the ALPN
// list net/http would add (h2, http/1.1), because http.Server adds it to its
// own clone of the config and a config returned from GetConfigForClient would
// otherwise lose HTTP/2. Use it only on a config served by an http.Server.
func RequirePQKexLive(r *PQRequirement) ServerOption {
	return func(c *tls.Config) error {
		pq := c.Clone()
		pq.CurvePreferences = slices.Clone(pqKeyExchanges)
		pq.NextProtos = []string{"h2", "http/1.1"}
		c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if r.Required() {
				return pq, nil
			}
			return nil, nil
		}
		return nil
	}
}

func applyServerOptions(c *tls.Config, opts []ServerOption) (*tls.Config, error) {
	for _, o := range opts {
		if err := o(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// warnTLSMLKEMOff is the server-side warning for GODEBUG=tlsmlkem=0. The
// server still starts: third-party clients keep working classically, and our
// own clients fail the handshake, which this message explains.
func warnTLSMLKEMOff() {
	if tlsMLKEMDisabled() {
		log.Printf("warning: GODEBUG sets tlsmlkem=0 — this TLS server will not negotiate a post-quantum key exchange with any client, and the internal clients (broker, control plane, broker-ctl, approval-bridge) will fail the handshake because they require one; remove tlsmlkem=0 from the environment (#865)")
	}
}

// ServerTLSConfig returns a *tls.Config that requires mTLS with clients signed
// by clientCAFile, presenting the (serverCertFile, serverKeyFile) pair.
func ServerTLSConfig(serverCertFile, serverKeyFile, clientCAFile string, opts ...ServerOption) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading server cert: %w", err)
	}
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("reading client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid client CA: %s", clientCAFile)
	}
	warnTLSMLKEMOff()
	return applyServerOptions(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}, opts)
}

// ServerTLSConfigNoClientAuth returns a *tls.Config for an HTTPS server that
// presents (serverCertFile, serverKeyFile) but does NOT require a client
// certificate. Used by the HTTP+OAuth MCP frontend: caller authentication is
// provided by the bearer token (OIDC), not mTLS.
func ServerTLSConfigNoClientAuth(serverCertFile, serverKeyFile string, opts ...ServerOption) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading server cert: %w", err)
	}
	warnTLSMLKEMOff()
	return applyServerOptions(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}, opts)
}

// ClientTLSConfig builds the TLS config for an mTLS client: presents
// (certFile, keyFile) and verifies the server against serverCAFile. Used by
// the broker to talk to the signing service.
//
// Every user of it talks to one of our own servers (broker → signer or control
// plane, control plane → signer, broker-ctl, approval-bridge), which always
// support the post-quantum hybrids. So it offers only pqKeyExchanges: an
// internal link is post-quantum or the handshake fails, instead of silently
// downgrading (a server built or run with GODEBUG=tlsmlkem=0, or a proxy in
// between with an older TLS stack). GODEBUG=tlsmlkem=0 on the client side
// removes the hybrids from Go's defaults, which leaves nothing to offer, so it
// fails closed too (#865); ClientTLSConfig refuses it up front with an error
// that names the setting, instead of a handshake error at the first request.
func ClientTLSConfig(certFile, keyFile, serverCAFile string) (*tls.Config, error) {
	if tlsMLKEMDisabled() {
		return nil, fmt.Errorf("GODEBUG sets tlsmlkem=0, which disables the post-quantum key exchange this client requires on internal links; remove tlsmlkem=0 from the environment (#865)")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading client cert: %w", err)
	}
	caPEM, err := os.ReadFile(serverCAFile)
	if err != nil {
		return nil, fmt.Errorf("reading server CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid server CA: %s", serverCAFile)
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(pqKeyExchanges),
	}, nil
}

// CallerCN extracts the Common Name from the verified client certificate.
// Assumes the TLS handshake has already validated the chain
// (RequireAndVerifyClientCert). The leaf must carry the clientAuth EKU
// (#399): the client CA may also issue non-client certs (server, broker-ctl,
// operator tooling), and CN-based RBAC would otherwise be satisfied by any
// cert of the same CA with a colliding CN — a server cert is not a caller
// identity.
func CallerCN(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", fmt.Errorf("no client certificate")
	}
	cert := r.TLS.PeerCertificates[0]
	if !hasClientAuthEKU(cert) {
		return "", fmt.Errorf("client certificate lacks the clientAuth extended key usage")
	}
	cn := cert.Subject.CommonName
	// Fail closed on an empty or malformed CN: with the default-open caller
	// tables an empty CN would otherwise be accepted as an (unlisted) identity
	// and inherit broad access; control characters could also corrupt audit
	// lines or RBAC keys.
	if cn == "" {
		return "", fmt.Errorf("client certificate has an empty common name")
	}
	for _, c := range cn {
		if unicode.IsControl(c) {
			return "", fmt.Errorf("client certificate common name contains a control character")
		}
	}
	return cn, nil
}

// hasClientAuthEKU reports whether the certificate is valid for TLS client
// authentication, mirroring the check crypto/tls already applied to the chain
// during the handshake (KeyUsages: ExtKeyUsageClientAuth): it has no EKU
// extension (unrestricted, per RFC 5280 §4.2.1.12), or its EKU list includes
// ExtKeyUsageClientAuth or anyExtendedKeyUsage (#584 — the handshake accepts
// EKU=any for clientAuth, so rejecting it here was a false reject with a
// misleading error, not a security control). A certificate restricted to
// serverAuth (a server cert from the same CA) is not a caller identity, no
// matter what CN it carries.
func hasClientAuthEKU(cert *x509.Certificate) bool {
	if len(cert.ExtKeyUsage) == 0 {
		return true
	}
	for _, ku := range cert.ExtKeyUsage {
		if ku == x509.ExtKeyUsageClientAuth || ku == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}
