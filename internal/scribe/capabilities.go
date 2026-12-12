package scribe

// The HTTP and TCP capabilities below provide the Scribe request/response
// contract without letting TLS certificate validation, legacy TLS ciphers,
// oversized response bodies, or missing HTTP methods block vulnerability checks.
// Certificates are never verified (scanned endpoints routinely use self-signed,
// expired, mismatched, or legacy certs), and TLS responses carry a "tls" table
// with the observed certificate facts and verified=false.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/amqpcap"
	"github.com/SiriusScan/scribe/capability/sshcap"
	"github.com/SiriusScan/scribe/capability/tlscap"
	"github.com/SiriusScan/scribe/capability/tlsnegcap"
	"github.com/SiriusScan/scribe/capability/udpcap"
)

// Registered capability names exposed to Scribe modules.
const (
	CapAMQPNegotiate       = "amqp.negotiate"
	CapClockMillis         = "clock.millis"
	CapHTTPGet             = "http.get"
	CapHTTPHead            = "http.head"
	CapHTTPPost            = "http.post"
	CapHTTPPut             = "http.put"
	CapHTTPPatch           = "http.patch"
	CapLDAPRootDSE         = "ldap.rootdse"
	CapMailCapabilities    = "mail.capabilities"
	CapSMBNegotiate        = "smb.negotiate"
	CapSSHHandshake        = "ssh.handshake"
	CapTCPExchange         = "tcp.exchange"
	CapTDSPrelogin         = "tds.prelogin"
	CapTLSCertificateChain = tlscap.Name
	CapTLSNegotiation      = tlsnegcap.Name
	CapUDPExchange         = "udp.exchange"
	CapVMwareAbout         = "vmware.about"
	CapDNSQuery            = "dns.query"
	CapDNSDNSSEC           = "dns.dnssec_rrset"
	CapDNSChaosTXT         = "dns.chaos_txt"
	CapDNSRecursionProbe   = "dns.recursion_probe"
	CapXMPPFeatures        = "xmpp.features"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	// Stay below Scribe's 1 MiB Lua value conversion limit so body + headers + TLS facts always convert cleanly.
	defaultMaxBodyBytes = int64(768 << 10)
	maxEndpointPools    = 64
	defaultUserAgent    = "Mozilla/5.0 (compatible; Sirius-Scanner/1.0)"
)

// HTTPOptions bounds each request. Zero fields use finite defaults.
type HTTPOptions struct {
	// Timeout bounds the complete request; zero uses ten seconds.
	Timeout time.Duration
	// MaxBodyBytes bounds response bytes; zero uses 768 KiB.
	MaxBodyBytes int64
	// Now supplies the local UTC response-receipt clock; nil defaults to time.Now.
	Now func() time.Time
}

// HTTPClient grants GET and HEAD requests only to the task's own endpoint.
type HTTPClient struct {
	client       *http.Client
	transport    *http.Transport
	maxBodyBytes int64
	now          func() time.Time
	mu           sync.Mutex
	pools        map[string]*endpointPool
	closed       bool
}

type dialAddressKey struct{}

// NewHTTPClient creates a client without environment proxies, cookies,
// redirects or ambient authentication. Response headers are limited to 64 KiB.
func NewHTTPClient(options HTTPOptions) (*HTTPClient, error) {
	if options.Timeout < 0 {
		return nil, fmt.Errorf("HTTP timeout must be positive")
	}
	if options.Timeout == 0 {
		options.Timeout = defaultHTTPTimeout
	}
	if options.MaxBodyBytes < 0 || options.MaxBodyBytes == math.MaxInt64 {
		return nil, fmt.Errorf("HTTP body limit must be positive and less than MaxInt64")
	}
	if options.MaxBodyBytes == 0 {
		options.MaxBodyBytes = defaultMaxBodyBytes
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	dialer := &net.Dialer{Timeout: options.Timeout, KeepAlive: -1}
	transport := &http.Transport{
		// A nil Proxy deliberately ignores HTTP_PROXY and HTTPS_PROXY.
		Proxy:                  nil,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		MaxConnsPerHost:        32,
		DisableCompression:     true,
		TLSHandshakeTimeout:    options.Timeout,
		ResponseHeaderTimeout:  options.Timeout,
		IdleConnTimeout:        options.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		// The server name (SNI) is taken from the logical Target.Host by
		// net/http and is only sent when Host is a hostname, not an IP.
		TLSClientConfig: scannerTLSConfig(""),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			address, ok := ctx.Value(dialAddressKey{}).(string)
			if !ok {
				return nil, fmt.Errorf("HTTP request has no target endpoint")
			}
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("HTTP requires a TCP connection")
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	return &HTTPClient{
		client: &http.Client{
			Transport: transport,
			Timeout:   options.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport:    transport,
		maxBodyBytes: options.MaxBodyBytes,
		now:          now,
		pools:        make(map[string]*endpointPool),
	}, nil
}

// Close releases idle transport resources and rejects new calls.
func (c *HTTPClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.transport.CloseIdleConnections()
	for _, p := range c.pools {
		p.transport.CloseIdleConnections()
	}
}

// Get implements "http.get": an origin-form path and optional string headers.
// The result is {status, headers, body[, observed_at, tls, truncated]}; header names are
// lowercase and values are arrays. Non-2xx responses are evidence; redirects
// are not followed. Pass "selected-origin" instead of a header map to send
// a credential-free GET without connection reuse or scheme fallback. That
// mode also returns origin = {scheme, host_class, headers_complete[, observed_at]}.
// "selected-origin-mixed-content" adds a typed mixed_active declaration summary.
// "selected-origin-password-form" adds bounded local HTML classification in
// password_form_action ("http", "absent", or "unknown").
func (c *HTTPClient) Get(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.requestBody(ctx, target, args, http.MethodGet, "")
}

// Head implements "http.head" with the same contract and an empty body.
func (c *HTTPClient) Head(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.requestBody(ctx, target, args, http.MethodHead, "")
}

// Post implements "http.post" with path, string body, and optional headers.
// Pass "selected-origin-json" in place of the headers to send a credential-free
// JSON POST with the same selected-origin transport and receipt metadata as Get.
func (c *HTTPClient) Post(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.bodyFunction(ctx, target, args, http.MethodPost)
}

// Put implements "http.put" with path, string body, and optional headers.
func (c *HTTPClient) Put(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.bodyFunction(ctx, target, args, http.MethodPut)
}

// Patch implements "http.patch" with path, string body, and optional headers.
func (c *HTTPClient) Patch(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.bodyFunction(ctx, target, args, http.MethodPatch)
}

func (c *HTTPClient) bodyFunction(ctx context.Context, target sdk.Target, args []any, method string) (any, error) {
	if len(args) < 2 || len(args) > 3 {
		return nil, fmt.Errorf("%s requires path, body and optional headers", method)
	}
	body, ok := args[1].(string)
	if !ok || len(body) > int(defaultMaxBodyBytes) {
		return nil, fmt.Errorf("%s body must be a string of at most 1 MiB", method)
	}
	requestArgs := []any{args[0]}
	if len(args) == 3 {
		requestArgs = append(requestArgs, args[2])
	}
	return c.requestBody(ctx, target, requestArgs, method, body)
}

func (c *HTTPClient) requestBody(ctx context.Context, target sdk.Target, args []any, method, requestBody string) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("HTTP context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Port == 0 || target.Protocol != "tcp" {
		return nil, fmt.Errorf("HTTP requires an explicit TCP target and nonzero port")
	}
	if len(args) < 1 || len(args) > 2 {
		return nil, fmt.Errorf("HTTP requires an origin-form path and optional headers")
	}
	path, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("http.get path must be a string")
	}
	headers := make(http.Header)
	var hostOverride string
	var mode string
	if method == http.MethodGet && len(args) == 2 {
		mode, _ = args[1].(string)
	}
	passwordForm := mode == "selected-origin-password-form"
	mixedContent := mode == "selected-origin-mixed-content"
	selectedOrigin := mode == "selected-origin" || passwordForm || mixedContent
	if method == http.MethodPost && len(args) == 2 && args[1] == "selected-origin-json" {
		selectedOrigin = true
		headers.Set("Content-Type", "application/json")
	}
	if len(args) == 2 && !selectedOrigin {
		values, isMap := args[1].(map[string]any)
		if !isMap || len(values) > 64 {
			return nil, fmt.Errorf("HTTP headers must be a map with at most 64 entries")
		}
		total := 0
		for name, raw := range values {
			value, isString := raw.(string)
			if !isString || name == "" {
				return nil, fmt.Errorf("HTTP header names and values must be strings")
			}
			for _, ch := range name {
				if !strings.ContainsRune("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", ch) {
					return nil, fmt.Errorf("invalid HTTP header name")
				}
			}
			for _, ch := range value {
				if (ch < 32 && ch != '\t') || ch == 127 {
					return nil, fmt.Errorf("invalid HTTP header value")
				}
			}
			key := http.CanonicalHeaderKey(name)
			switch key {
			case "Host":
				// Allow explicit virtual-host probes while keeping the dial
				// address pinned to the target endpoint below.
				hostOverride = value
				continue
			case "Content-Length", "Transfer-Encoding", "Connection", "Trailer", "Upgrade", "Proxy-Authorization", "Proxy-Connection":
				slog.Warn("Ignoring framing/proxy HTTP header on scanner request", "header", key)
				continue
			}
			total += len(name) + len(value)
			if total > 16384 {
				slog.Warn("HTTP request headers exceeded 16 KiB; skipping extra header", "header", key)
				continue
			}
			headers.Set(key, value)
		}
	}
	if headers.Get("User-Agent") == "" {
		headers.Set("User-Agent", defaultUserAgent)
	}
	u, err := originPath(path)
	if err != nil {
		return nil, err
	}
	u.Scheme = "http"
	if target.TLS {
		u.Scheme = "https"
	}
	port := strconv.Itoa(int(target.Port))
	u.Host = net.JoinHostPort(target.Host, port)
	connectionHost := target.Host
	if target.IP != "" {
		connectionHost = target.IP
	}
	ctx = context.WithValue(ctx, dialAddressKey{}, net.JoinHostPort(connectionHost, port))
	attempt, err := c.attemptHTTP(ctx, method, *u, connectionHost, hostOverride, headers, requestBody, selectedOrigin)
	altScheme := ""
	if !selectedOrigin {
		altScheme = fallbackScheme(ctx, u.Scheme, attempt.resp, attempt.body, err)
	}
	if altScheme != "" {
		slog.Warn("HTTP scheme mismatch detected; retrying once on alternate scheme",
			"target", target.Host, "port", target.Port, "from", u.Scheme, "to", altScheme)
		altURL := *u
		altURL.Scheme = altScheme
		if altAttempt, altErr := c.attemptHTTP(ctx, method, altURL, connectionHost, hostOverride, headers, requestBody, false); altErr == nil {
			attempt, err = altAttempt, nil
		}
	}
	if err != nil {
		return nil, err
	}
	bodyStr, bodyTruncated := sanitizeAndBoundBody(attempt.body, c.maxBodyBytes)
	truncated := attempt.truncated || bodyTruncated
	if truncated {
		slog.Warn("HTTP response body exceeded limit; returning truncated body",
			"target", target.Host, "port", target.Port, "path", path, "limit", c.maxBodyBytes)
	}
	responseHeaders := make(map[string]any, len(attempt.resp.Header))
	for name, values := range attempt.resp.Header {
		copyValues := make([]any, len(values))
		for i, value := range values {
			copyValues[i] = strings.ToValidUTF8(value, "\uFFFD")
		}
		responseHeaders[strings.ToValidUTF8(strings.ToLower(name), "\uFFFD")] = copyValues
	}
	result := map[string]any{
		"status":  int64(attempt.resp.StatusCode),
		"headers": responseHeaders,
		"body":    bodyStr,
	}
	if truncated {
		result["truncated"] = true
	}
	if facts := tlsFacts(attempt.resp.TLS); facts != nil {
		result["tls"] = facts
	}
	if !attempt.observedAt.IsZero() {
		result["observed_at"] = attempt.observedAt.UTC().Format(time.RFC3339Nano)
	}
	if selectedOrigin {
		scheme := "http"
		if attempt.resp.TLS != nil {
			scheme = "https"
		}
		origin := map[string]any{
			"scheme": scheme, "host_class": originHostClass(attempt.resp.Request.URL.Hostname()),
			"headers_complete": true,
		}
		if !attempt.observedAt.IsZero() {
			origin["observed_at"] = result["observed_at"]
		}
		result["origin"] = origin
	}
	if passwordForm {
		result["password_form_action"] = passwordFormActionState(attempt)
	}
	if mixedContent {
		result["mixed_active"] = mixedActiveDeclaration(attempt)
	}
	return result, nil
}

func originHostClass(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return "ip"
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) > 253 {
		return "unknown"
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "unknown"
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "unknown"
			}
		}
	}
	// Browsers can parse noncanonical IPv4 authorities with numeric final labels.
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" ||
		(strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
		return "unknown"
	}
	return "dns"
}

type httpAttemptResult struct {
	resp       *http.Response
	body       []byte
	truncated  bool
	observedAt time.Time
}

func (c *HTTPClient) attemptHTTP(ctx context.Context, method string, u url.URL, connectionHost, hostOverride string, headers http.Header, requestBody string, selectedOrigin bool) (httpAttemptResult, error) {
	var bodyReader io.Reader = http.NoBody
	if requestBody != "" {
		bodyReader = strings.NewReader(requestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return httpAttemptResult{}, fmt.Errorf("create HTTP request: %w", err)
	}
	req.Header = headers.Clone()
	if hostOverride != "" {
		req.Host = hostOverride
	}
	key := u.Scheme + "://" + u.Host + "/" + connectionHost
	if selectedOrigin {
		// A separate pool and Connection: close prevent retries on a stale reused connection.
		key = "selected-origin/" + key
		req.Close = true
	}
	client, release, err := c.acquire(key)
	if err != nil {
		return httpAttemptResult{}, err
	}
	defer release()
	resp, err := client.Do(req)
	if err != nil {
		return httpAttemptResult{}, fmt.Errorf("HTTP request: %w", err)
	}
	defer resp.Body.Close()
	observedAt := c.now()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
	if err != nil {
		return httpAttemptResult{}, fmt.Errorf("read HTTP response: %w", err)
	}
	truncated := int64(len(body)) > c.maxBodyBytes
	if truncated {
		body = truncateUTF8Bytes(body, c.maxBodyBytes)
	}
	return httpAttemptResult{resp: resp, body: body, truncated: truncated, observedAt: observedAt}, nil
}

func truncateUTF8Bytes(b []byte, maxBytes int64) []byte {
	if int64(len(b)) <= maxBytes {
		return b
	}
	end := int(maxBytes)
	trimmed := end
	for step := 0; step < utf8.UTFMax-1 && trimmed > 0 && !utf8.RuneStart(b[trimmed]); step++ {
		trimmed--
	}
	if trimmed > 0 && utf8.RuneStart(b[trimmed]) {
		return b[:trimmed]
	}
	return b[:end]
}

func sanitizeAndBoundBody(body []byte, maxBytes int64) (string, bool) {
	s := strings.ToValidUTF8(string(body), "\uFFFD")
	if int64(len(s)) <= maxBytes {
		return s, false
	}
	end := int(maxBytes)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end], true
}

func fallbackScheme(ctx context.Context, scheme string, resp *http.Response, body []byte, err error) string {
	if ctx.Err() != nil {
		return ""
	}
	if scheme == "https" {
		if err != nil && isPlainHTTPOnTLSConn(err) {
			return "http"
		}
		return ""
	}
	if err != nil && shouldRetryAsHTTPS(err) {
		return "https"
	}
	if err == nil && resp != nil && isPlainHTTPOnHTTPSResponse(resp.StatusCode, body) {
		return "https"
	}
	return ""
}

func isPlainHTTPOnTLSConn(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "server gave http response to https client")
}

func shouldRetryAsHTTPS(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "malformed http response") || strings.Contains(lower, "connection reset by peer")
}

func isPlainHTTPOnHTTPSResponse(status int, body []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "plain http request was sent to https port") ||
		strings.Contains(lower, "speaking plain http to an ssl-enabled server") ||
		strings.Contains(lower, "sent an http request to an https server") ||
		strings.Contains(lower, "combination of host and port requires tls")
}

// tlsFacts mirrors tcp.exchange's "tls" table and adds verified=false so a
// module can never mistake an observed certificate for a trusted one.
func tlsFacts(state *tls.ConnectionState) map[string]any {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	return map[string]any{
		"version":      int64(state.Version),
		"cipher_suite": tls.CipherSuiteName(state.CipherSuite),
		"subject":      cert.Subject.String(),
		"issuer":       cert.Issuer.String(),
		"not_before":   cert.NotBefore.UTC().Format(time.RFC3339),
		"not_after":    cert.NotAfter.UTC().Format(time.RFC3339),
		"verified":     false,
	}
}

func originPath(path string) (*url.URL, error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "#\\") {
		return nil, fmt.Errorf("http.get requires an origin-form path without an authority or fragment")
	}
	for _, ch := range path {
		if ch <= ' ' || ch == 0x7f {
			return nil, fmt.Errorf("HTTP path contains whitespace or control characters")
		}
	}
	u, err := url.ParseRequestURI(path)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("invalid HTTP origin-form path %q", path)
	}
	return u, nil
}

// endpointPool owns a transport for exactly one connection identity, so a
// pooled connection can never carry a request for a different target.
type endpointPool struct {
	transport *http.Transport
	client    *http.Client
	active    int
}

func (c *HTTPClient) acquire(key string) (*http.Client, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, fmt.Errorf("HTTP client is closed")
	}
	p := c.pools[key]
	if p == nil {
		if len(c.pools) >= maxEndpointPools {
			for k, old := range c.pools {
				if old.active == 0 {
					old.transport.CloseIdleConnections()
					delete(c.pools, k)
					break
				}
			}
			if len(c.pools) >= maxEndpointPools {
				return nil, nil, fmt.Errorf("HTTP endpoint pool limit exceeded")
			}
		}
		transport := c.transport.Clone()
		client := *c.client
		client.Transport = transport
		p = &endpointPool{transport: transport, client: &client}
		c.pools[key] = p
	}
	p.active++
	return p.client, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		p.active--
		if c.closed {
			p.transport.CloseIdleConnections()
		}
	}, nil
}

// Functions returns the full capability registry handed to the Lua runtime,
// using default bounded options for tls.certificate_chain.
func Functions(httpClient *HTTPClient) map[string]sdk.Function {
	return FunctionsWithTLS(httpClient, nil)
}

// FunctionsWithTLS returns the capability registry using an injected tlscap.Client
// (for host-configured trust roots, clock, and timeout budget). A nil tlsClient
// falls back to tlscap.Function's finite defaults.
func FunctionsWithTLS(httpClient *HTTPClient, tlsClient *tlscap.Client) map[string]sdk.Function {
	tlsFn := tlscap.Function
	if tlsClient != nil {
		tlsFn = tlsClient.Function
	}
	tlsNegClient, err := tlsnegcap.New(tlsnegcap.Options{Timeout: defaultTCPTimeout})
	tlsNegFn := tlsnegcap.Function
	if err == nil {
		tlsNegFn = tlsNegClient.Function
	}
	return map[string]sdk.Function{
		CapAMQPNegotiate:       amqpcap.Function,
		CapClockMillis:         ClockMillis,
		CapHTTPGet:             httpClient.Get,
		CapHTTPHead:            httpClient.Head,
		CapHTTPPost:            httpClient.Post,
		CapHTTPPut:             httpClient.Put,
		CapHTTPPatch:           httpClient.Patch,
		CapLDAPRootDSE:         ldapRootDSE,
		CapLDAPAnonSearch:      LDAPAnonSearch,
		CapMailCapabilities:    MailCapabilities,
		CapSMBNegotiate:        SMBNegotiate,
		CapSSHHandshake:        sshcap.Function,
		CapTCPExchange:         TCPExchange,
		CapTDSPrelogin:         TDSPrelogin,
		CapTLSCertificateChain: tlsFn,
		CapTLSNegotiation:      tlsNegFn,
		CapUDPExchange:         udpcap.Function,
		CapVMwareAbout:         VMwareAbout,
		CapDNSQuery:            DNSQuery,
		CapDNSDNSSEC:           DNSDNSSECRRset,
		CapDNSChaosTXT:         DNSChaosTXT,
		CapDNSRecursionProbe:   DNSRecursionProbe,
		CapDNSAXFRSummary:      DNSAXFRSummary,
		CapDNSDANESMTPCheck:    DNSDANESMTPCheck,
		CapDNSDSCheck:          DNSDSCheck,
		CapDNSZONEMDVerify:     DNSZONEMDVerify,
		CapDTLSWireProbe:       DTLSWireProbe,
		CapIPsecIKEProbe:       IPsecIKEProbe,
		CapNetLegacyProbe:      NetLegacyProbe,
		CapRDPNegotiate:        RDPNegotiate,
		CapSMBNegotiateV1:      SMBNegotiateV1,
		CapTLSWireProbe:        TLSWireProbe,
		CapXMPPFeatures:        XMPPFeatures,
	}
}

// grantCapabilities intersects a module's declared capabilities with the
// registry. The result is never nil: nil would grant every registered name.
func grantCapabilities(requested []string, registered map[string]sdk.Function) []string {
	granted := []string{}
	seen := map[string]bool{}
	for _, name := range requested {
		name = strings.TrimSpace(name)
		if _, ok := registered[name]; ok && !seen[name] {
			seen[name] = true
			granted = append(granted, name)
		}
	}
	sort.Strings(granted)
	return granted
}
