package auth

import (
	"crypto/tls"
	"slices"
)

// PQKeyExchanges returns the post-quantum hybrid key exchanges our TLS clients
// offer when a link must not fall back to a classical one (internal links, and
// a Kubernetes cluster with require_pq_kex, #877). It is a fresh copy, so a
// caller can use it as a tls.Config's CurvePreferences.
func PQKeyExchanges() []tls.CurveID {
	return slices.Clone(pqKeyExchanges)
}

// TLSMLKEMDisabled reports whether the process runs with GODEBUG=tlsmlkem=0,
// which removes the post-quantum hybrids from crypto/tls and so leaves a client
// restricted to PQKeyExchanges with nothing to offer. Such a client must fail
// closed with an error naming the setting, as ClientTLSConfig does (#865).
func TLSMLKEMDisabled() bool {
	return tlsMLKEMDisabled()
}
