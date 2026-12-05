package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Response read caps: a get/list response is JSON the model will consume; logs
// are additionally bounded by tail_lines at the request level.
const (
	apiMaxBytes  = 4 * 1024 * 1024
	logsMaxBytes = 512 * 1024
)

// FieldManager identifies this broker in server-side-apply ownership.
const FieldManager = "infrabroker"

// Target is the connection identity of one cluster: where the API server is
// and which CA signs it. Both are public material (they travel from the
// signer to the broker over /v1/clusters).
type Target struct {
	APIServer string // e.g. https://10.0.0.5:6443
	CAPEM     []byte // PEM bundle of the cluster CA
	// RequirePQKex restricts the TLS handshake to TLS 1.3 with the
	// post-quantum hybrid key exchanges (auth.PQKeyExchanges), so a call to an
	// API server (or a TLS proxy in front of it) without them fails instead of
	// falling back to a classical key exchange (#877).
	RequirePQKex bool
}

// httpClientFor builds an http.Client pinned to the target's CA. No system
// roots: the cluster CA is the only trust anchor (fail-closed). The client is
// single-use by design (one per K8sExecute / MintToken, discarded with the
// token), so keep-alives are disabled: a pooled connection in a Transport
// nobody closes would otherwise park a TLS socket and its readLoop/writeLoop
// goroutines until the server's idle timeout — per call, unbounded behind a
// load balancer with long keep-alives (#596).
//
// Without RequirePQKex the TLS config keeps Go's defaults (TLS 1.2 minimum, the
// default key exchanges, which prefer X25519MLKEM768), so a cluster on TLS 1.2
// or without the hybrid keeps working and the negotiated exchange is only
// recorded (Client.TLSKex). With it, pqTransport restricts the handshake to
// the post-quantum hybrids over TLS 1.3 (#877).
func httpClientFor(t Target, timeout time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(t.CAPEM) {
		return nil, fmt.Errorf("k8s: no CA certificate parsed for %s", t.APIServer)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	if t.RequirePQKex {
		if err := pqTransport(tr, pool); err != nil {
			return nil, err
		}
	}
	return &http.Client{
		Timeout: timeout,
		// Never follow a redirect: it would re-send the Authorization header (the
		// bound token, or the signer's standing minter token) and, for 307/308,
		// the body to a target outside the CA-pinned TLS channel, e.g. a plain
		// http:// URL on the same host. A 3xx is returned as-is and surfaces as a
		// StatusError (#801; same idiom as the webhook notifier, #453).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     tr,
	}, nil
}

// Client performs the five curated verbs against one cluster with one
// short-lived bearer token. It is built per operation and discarded with the
// token — the broker holds no standing cluster credential.
type Client struct {
	target Target
	token  string
	http   *http.Client
	// tlsKex is the key exchange of the last call that reached the API server
	// (keep-alives are off, so every call has its own handshake), for the
	// audit record's tls_kex (#877).
	tlsKex string
}

// TLSKex returns the TLS key exchange negotiated by the last call that reached
// the API server, in the form of the audit field tls_kex, or "" if no call got
// that far.
func (c *Client) TLSKex() string { return c.tlsKex }

// NewClient builds a client for one operation. token is the ephemeral bound
// ServiceAccount token minted by the signer.
func NewClient(t Target, token string, timeout time.Duration) (*Client, error) {
	hc, err := httpClientFor(t, timeout)
	if err != nil {
		return nil, err
	}
	return &Client{target: t, token: token, http: hc}, nil
}

// resourcePath builds the REST path for a resource, with every component
// path-escaped (they are charset-validated upstream; the escape is defense in
// depth, not a sanitizer).
func resourcePath(def ResourceDef, namespace, name string) string {
	var b strings.Builder
	if def.Group == "" {
		b.WriteString("/api/" + url.PathEscape(def.Version))
	} else {
		b.WriteString("/apis/" + url.PathEscape(def.Group) + "/" + url.PathEscape(def.Version))
	}
	if def.Namespaced && namespace != "" {
		b.WriteString("/namespaces/" + url.PathEscape(namespace))
	}
	b.WriteString("/" + url.PathEscape(def.Resource))
	if name != "" {
		b.WriteString("/" + url.PathEscape(name))
	}
	return b.String()
}

// do runs one request and returns the (bounded) response body. A non-2xx
// answer surfaces the API server's Status message, so the agent sees "pods
// \"x\" not found" instead of a bare status code.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, contentType string, body []byte, maxBytes int64) (string, int, error) {
	u := strings.TrimRight(c.target.APIServer, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return "", 0, fmt.Errorf("k8s: building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Never wrap the raw error: a *url.Error (and the *net.OpError beneath it)
		// embeds the request URL / dial address — the API-server host and port —
		// which the broker must never surface to the model. Report only the
		// method+path and a coarse, address-free cause (#204).
		//
		// A PQKexError is the exception: its text is address-free by
		// construction, and it is what tells the operator why the call failed.
		var pe *PQKexError
		if errors.As(err, &pe) {
			return "", 0, fmt.Errorf("k8s: %s %s: %w", method, path, pe)
		}
		return "", 0, fmt.Errorf("k8s: %s %s: %s", method, path, transportErrorCause(err))
	}
	defer resp.Body.Close()
	c.tlsKex = tlsKex(resp.TLS)
	// Read one past the cap so a truncated body is distinguishable from a full
	// response of exactly maxBytes. Returning a silent partial 2xx would look
	// complete to the model (truncated lists/secrets/logs) — fail closed like
	// GetFile (#355).
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", resp.StatusCode, fmt.Errorf("k8s: reading response: %w", err)
	}
	if int64(len(rb)) > maxBytes {
		return "", resp.StatusCode, fmt.Errorf("k8s: %s %s: response exceeds %d-byte limit", method, path, maxBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", resp.StatusCode, &StatusError{Method: method, Path: path, Code: resp.StatusCode, msg: statusMessage(rb, resp.StatusCode)}
	}
	return string(rb), resp.StatusCode, nil
}

// StatusError is a non-2xx answer from the API server. Error() is the text that
// reaches the model: the API server's Status message with the authenticated
// principal redacted. The server's Forbidden message names the bound
// ServiceAccount ("User \"system:serviceaccount:<ns>:<sa>\" cannot get resource
// ..."), which is the sa_bindings identity the broker keeps off the model-facing
// wire everywhere else (#455); the verb/resource/namespace text that explains
// the denial is kept (#669). Detail() is the unredacted text for the
// operator-side audit record and the signer-side minter diagnostics.
type StatusError struct {
	Method string
	Path   string
	Code   int
	msg    string // "<code> <API-server message>", unredacted
}

// Error returns the model-safe (principal-redacted) message.
func (e *StatusError) Error() string {
	return fmt.Sprintf("k8s: %s %s: %s", e.Method, e.Path, RedactPrincipal(e.msg))
}

// Detail returns the unredacted message, for operator-side audit/logs only.
func (e *StatusError) Detail() string {
	return fmt.Sprintf("k8s: %s %s: %s", e.Method, e.Path, e.msg)
}

var (
	// rePrincipalClause matches the principal clause of a Forbidden/Unauthorized
	// Status message: User "system:serviceaccount:agents:broker-platform".
	rePrincipalClause = regexp.MustCompile(`User "[^"]*"`)
	// reSAIdentity matches any remaining ServiceAccount identity outside that
	// clause (system:serviceaccount:<ns>:<name>, system:serviceaccounts:<ns>).
	reSAIdentity = regexp.MustCompile(`system:serviceaccounts?:[^\s"',;)]*`)
)

// RedactPrincipal replaces the authenticated principal named in an API-server
// message (the bound ServiceAccount) with a placeholder, keeping the rest of
// the text (verb, resource, namespace) intact.
func RedactPrincipal(s string) string {
	s = rePrincipalClause.ReplaceAllString(s, `User "<bound service account>"`)
	return reSAIdentity.ReplaceAllString(s, "<bound service account>")
}

// transportErrorCause classifies an http.Client.Do error into an address-free
// message. The underlying *url.Error / *net.OpError text carries the API-server
// host and port, which must never reach the model (#204), so only the shape of
// the failure is surfaced — enough to tell a connectivity problem from a policy
// denial, without the address.
func transportErrorCause(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "request timed out"
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Timeout() {
		return "request timed out"
	}
	return "could not reach the API server"
}

// statusMessage extracts the message from a Kubernetes Status error body.
func statusMessage(body []byte, code int) string {
	if code >= 300 && code < 400 {
		// A redirect is never followed (#801). Its body is typically an HTML stub
		// echoing the Location target, so report the status only.
		return fmt.Sprintf("%d redirect not followed", code)
	}
	var st struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(body, &st); err == nil && st.Message != "" {
		return fmt.Sprintf("%d %s", code, st.Message)
	}
	return fmt.Sprintf("%d %s", code, strings.TrimSpace(string(body)))
}

// Get retrieves one object as JSON.
func (c *Client) Get(ctx context.Context, def ResourceDef, namespace, name string) (string, error) {
	out, _, err := c.do(ctx, http.MethodGet, resourcePath(def, namespace, name), nil, "", nil, apiMaxBytes)
	return out, err
}

// ListOptions bound a List call.
type ListOptions struct {
	LabelSelector string
	FieldSelector string
	Limit         int // 0 = server default
}

// List retrieves a collection as JSON. An empty namespace on a namespaced
// resource lists across all namespaces (subject to the SA's RBAC).
func (c *Client) List(ctx context.Context, def ResourceDef, namespace string, opt ListOptions) (string, error) {
	q := url.Values{}
	if opt.LabelSelector != "" {
		q.Set("labelSelector", opt.LabelSelector)
	}
	if opt.FieldSelector != "" {
		q.Set("fieldSelector", opt.FieldSelector)
	}
	if opt.Limit > 0 {
		q.Set("limit", strconv.Itoa(opt.Limit))
	}
	out, _, err := c.do(ctx, http.MethodGet, resourcePath(def, namespace, ""), q, "", nil, apiMaxBytes)
	return out, err
}

// LogOptions bound a Logs call.
type LogOptions struct {
	Container    string
	TailLines    int // <=0 selects the 200-line default
	SinceSeconds int
}

// Logs retrieves (plain-text) container logs from a pod.
func (c *Client) Logs(ctx context.Context, namespace, pod string, opt LogOptions) (string, error) {
	q := url.Values{}
	if opt.Container != "" {
		q.Set("container", opt.Container)
	}
	tail := opt.TailLines
	if tail <= 0 {
		tail = 200
	}
	q.Set("tailLines", strconv.Itoa(tail))
	if opt.SinceSeconds > 0 {
		q.Set("sinceSeconds", strconv.Itoa(opt.SinceSeconds))
	}
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(pod) + "/log"
	out, _, err := c.do(ctx, http.MethodGet, path, q, "", nil, logsMaxBytes)
	return out, err
}

// Delete removes one object.
func (c *Client) Delete(ctx context.Context, def ResourceDef, namespace, name string) (string, error) {
	out, _, err := c.do(ctx, http.MethodDelete, resourcePath(def, namespace, name), nil, "", nil, apiMaxBytes)
	return out, err
}

// Apply performs a server-side apply (create-or-update) of a JSON manifest as
// fieldManager=infrabroker. The API server enforces that the manifest's
// metadata matches the path; a field-manager conflict fails the apply (there
// is no force override — the broker never overwrites another manager's fields).
func (c *Client) Apply(ctx context.Context, def ResourceDef, namespace, name string, manifest []byte) (string, error) {
	q := url.Values{}
	q.Set("fieldManager", FieldManager)
	out, _, err := c.do(ctx, http.MethodPatch, resourcePath(def, namespace, name), q,
		"application/apply-patch+yaml", manifest, apiMaxBytes)
	return out, err
}

// MinterTarget is one cluster's token-minting identity: the API server, its
// CA, and the path to the minter credential — a ServiceAccount token whose
// entire RBAC is `create` on `serviceaccounts/token` for the bound SAs. It is
// the signer's only standing cluster credential, read per call so an
// externally rotated file is picked up without a reload.
type MinterTarget struct {
	Target
	TokenFile string
}

// Minter mints short-lived bound ServiceAccount tokens via the TokenRequest
// API. It satisfies the signer's TokenMinter interface.
type Minter struct {
	targets map[string]MinterTarget
	timeout time.Duration
}

// NewMinter builds a minter over the configured clusters.
func NewMinter(targets map[string]MinterTarget) *Minter {
	return &Minter{targets: targets, timeout: 15 * time.Second}
}

// MintedToken is a bound ServiceAccount token from MintToken.
type MintedToken struct {
	Token  string
	Expiry time.Time
	// TLSKex is the TLS key exchange the TokenRequest call negotiated with the
	// API server, for the signer's issuance record (tls_kex, #877).
	TLSKex string
}

// MintToken requests a bound token for namespace/sa on cluster with the given
// TTL, returning the token, its expiry and the key exchange of the call.
func (m *Minter) MintToken(ctx context.Context, cluster, namespace, sa string, ttl time.Duration) (MintedToken, error) {
	t, ok := m.targets[cluster]
	if !ok {
		return MintedToken{}, fmt.Errorf("k8s: unknown cluster %q", cluster)
	}
	minterTok, err := os.ReadFile(t.TokenFile)
	if err != nil {
		return MintedToken{}, fmt.Errorf("k8s: reading minter token: %w", err)
	}
	c, err := NewClient(t.Target, strings.TrimSpace(string(minterTok)), m.timeout)
	if err != nil {
		return MintedToken{}, err
	}

	body, err := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       map[string]any{"expirationSeconds": int(ttl / time.Second)},
	})
	if err != nil {
		return MintedToken{}, err
	}
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/serviceaccounts/" + url.PathEscape(sa) + "/token"
	out, _, err := c.do(ctx, http.MethodPost, path, nil, "application/json", body, apiMaxBytes)
	if err != nil {
		// The minter's error is operator-side detail (the signer maps it to a
		// generic 502 for the wire, #455), so keep the unredacted API message
		// and the TLS error under a refused require_pq_kex handshake.
		var se *StatusError
		var pe *PQKexError
		if errors.As(err, &se) || errors.As(err, &pe) {
			return MintedToken{}, fmt.Errorf("minting token for %s/%s on %q: %s", namespace, sa, cluster, AuditDetail(err))
		}
		return MintedToken{}, fmt.Errorf("minting token for %s/%s on %q: %w", namespace, sa, cluster, err)
	}
	var tr struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &tr); err != nil || tr.Status.Token == "" {
		return MintedToken{}, fmt.Errorf("k8s: invalid TokenRequest response for %q", cluster)
	}
	return MintedToken{Token: tr.Status.Token, Expiry: tr.Status.ExpirationTimestamp, TLSKex: c.TLSKex()}, nil
}
