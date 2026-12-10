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
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/udpcap"
)

// Registered capability names exposed to Scribe modules.
const (
	CapHTTPGet     = "http.get"
	CapHTTPHead    = "http.head"
	CapHTTPPost    = "http.post"
	CapHTTPPut     = "http.put"
	CapHTTPPatch   = "http.patch"
	CapTCPExchange = "tcp.exchange"
	CapUDPExchange = "udp.exchange"
)

const (
	defaultHTTPTimeout  = 10 * time.Second
	// Stay below Scribe's 1 MiB Lua value conversion limit so body + headers + TLS facts always convert cleanly.
	defaultMaxBodyBytes = int64(768 << 10)
	maxEndpointPools    = 64
)

// HTTPOptions bounds each request. Zero fields use finite defaults.
type HTTPOptions struct {
	// Timeout bounds the complete request; zero uses ten seconds.
	Timeout time.Duration
	// MaxBodyBytes bounds response bytes; zero uses 1 MiB.
	MaxBodyBytes int64
}

// HTTPClient grants GET and HEAD requests only to the task's own endpoint.
type HTTPClient struct {
	client       *http.Client
	transport    *http.Transport
	maxBodyBytes int64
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
// The result is {status, headers, body[, tls, truncated]}; header names are
// lowercase and values are arrays. Non-2xx responses are evidence; redirects
// are not followed.
func (c *HTTPClient) Get(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.requestBody(ctx, target, args, http.MethodGet, "")
}

// Head implements "http.head" with the same contract and an empty body.
func (c *HTTPClient) Head(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return c.requestBody(ctx, target, args, http.MethodHead, "")
}

// Post implements "http.post" with path, string body, and optional headers.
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
	if len(args) == 2 {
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
	var bodyReader io.Reader = http.NoBody
	if requestBody != "" {
		bodyReader = strings.NewReader(requestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("create HTTP request: %w", err)
	}
	req.Header = headers
	if hostOverride != "" {
		req.Host = hostOverride
	}
	client, release, err := c.acquire(u.Scheme + "://" + u.Host + "/" + connectionHost)
	if err != nil {
		return nil, err
	}
	defer release()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read HTTP response: %w", err)
	}
	truncated := false
	if int64(len(body)) > c.maxBodyBytes {
		slog.Warn("HTTP response body exceeded limit; returning truncated body",
			"target", target.Host, "port", target.Port, "path", path, "limit", c.maxBodyBytes)
		body = body[:c.maxBodyBytes]
		truncated = true
	}
	responseHeaders := make(map[string]any, len(resp.Header))
	for name, values := range resp.Header {
		copyValues := make([]any, len(values))
		for i, value := range values {
			copyValues[i] = value
		}
		responseHeaders[strings.ToLower(name)] = copyValues
	}
	result := map[string]any{
		"status":  int64(resp.StatusCode),
		"headers": responseHeaders,
		"body":    string(body),
	}
	if truncated {
		result["truncated"] = true
	}
	if facts := tlsFacts(resp.TLS); facts != nil {
		result["tls"] = facts
	}
	return result, nil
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

// Functions returns the full capability registry handed to the Lua runtime.
func Functions(httpClient *HTTPClient) map[string]sdk.Function {
	return map[string]sdk.Function{
		CapHTTPGet:     httpClient.Get,
		CapHTTPHead:    httpClient.Head,
		CapHTTPPost:    httpClient.Post,
		CapHTTPPut:     httpClient.Put,
		CapHTTPPatch:   httpClient.Patch,
		CapTCPExchange: TCPExchange,
		CapUDPExchange: udpcap.Function,
	}
}

// grantCapabilities returns all registered scanner capabilities so an
// incomplete or missing manifest capabilities list never blocks a module from
// running. Unregistered names are still reported via unsupportedCapabilities.
func grantCapabilities(_ []string, registered map[string]sdk.Function) []string {
	granted := make([]string, 0, len(registered))
	for name := range registered {
		granted = append(granted, name)
	}
	sort.Strings(granted)
	return granted
}
