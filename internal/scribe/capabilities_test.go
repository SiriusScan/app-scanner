package scribe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
)

func endpoint(t *testing.T, server *httptest.Server) (string, uint16) {
	t.Helper()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port)
}

func newTestClient(t *testing.T) *HTTPClient {
	t.Helper()
	client, err := NewHTTPClient(HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func responseMap(t *testing.T) func(any, error) map[string]any {
	return func(value any, err error) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		m, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("response is %T", value)
		}
		return m
	}
}

func TestHTTPGetPlainResponseShape(t *testing.T) {
	var gotHost, gotPath, gotHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotPath, gotHeader = r.Host, r.URL.RequestURI(), r.Header.Get("X-Probe")
		w.Header().Add("X-Multi", "one")
		w.Header().Add("X-Multi", "two")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client := newTestClient(t)
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

	resp := responseMap(t)(client.Get(context.Background(), target, []any{"/status?detail=1", map[string]any{"x-probe": "yes"}}))
	if resp["status"] != int64(http.StatusTeapot) || resp["body"] != "hello" {
		t.Fatalf("response = %v", resp)
	}
	headers, ok := resp["headers"].(map[string]any)
	if !ok {
		t.Fatalf("headers = %T", resp["headers"])
	}
	if multi, isList := headers["x-multi"].([]any); !isList || !slices.Equal(multi, []any{"one", "two"}) {
		t.Fatalf("x-multi = %#v", headers["x-multi"])
	}
	if _, present := resp["tls"]; present {
		t.Fatal("plain HTTP must not report TLS facts")
	}
	if gotPath != "/status?detail=1" || gotHeader != "yes" || gotHost != net.JoinHostPort(ip, strconv.Itoa(int(port))) {
		t.Fatalf("server saw host=%q path=%q header=%q", gotHost, gotPath, gotHeader)
	}

	head := responseMap(t)(client.Head(context.Background(), target, []any{"/"}))
	if head["status"] != int64(http.StatusTeapot) || head["body"] != "" {
		t.Fatalf("head = %v", head)
	}
}

func TestHTTPResponseReceiptClock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", "Wed, 01 Jan 2020 00:00:00 GMT")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
	fixed := time.Date(2026, time.April, 15, 1, 2, 3, 456000000, time.FixedZone("UTC+02", 2*60*60))

	for _, clock := range []struct {
		name string
		now  func() time.Time
		want string
	}{
		{"fixed", func() time.Time { return fixed }, "2026-04-14T23:02:03.456Z"},
		{"zero", func() time.Time { return time.Time{} }, ""},
	} {
		t.Run(clock.name, func(t *testing.T) {
			client, err := NewHTTPClient(HTTPOptions{Now: clock.now})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)

			for _, request := range []struct {
				name           string
				call           sdk.Function
				args           []any
				selectedOrigin bool
			}{
				{"head", client.Head, []any{"/"}, false},
				{"get", client.Get, []any{"/"}, false},
				{"selected-origin", client.Get, []any{"/", "selected-origin"}, true},
			} {
				t.Run(request.name, func(t *testing.T) {
					resp := responseMap(t)(request.call(context.Background(), target, request.args))
					assertObservedAt := func(label string, fields map[string]any) {
						t.Helper()
						got, present := fields["observed_at"]
						if clock.want == "" {
							if present {
								t.Errorf("%s.observed_at = %v, want omitted", label, got)
							}
						} else if got != clock.want {
							t.Errorf("%s.observed_at = %v, want %q", label, got, clock.want)
						}
					}
					assertObservedAt("response", resp)
					if request.selectedOrigin {
						origin, ok := resp["origin"].(map[string]any)
						if !ok {
							t.Fatalf("origin = %#v, want a map", resp["origin"])
						}
						assertObservedAt("origin", origin)
					}
				})
			}
		})
	}
}

func TestHTTPGetSelfSignedTLSWithSNI(t *testing.T) {
	var serverName, host string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverName, host = r.TLS.ServerName, r.Host
		_, _ = w.Write([]byte("secure"))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client := newTestClient(t)

	// The certificate is self-signed and does not name this host; the stock
	// capability would fail here.
	target := sdk.Target{Host: "scanner-fixture.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	resp := responseMap(t)(client.Get(context.Background(), target, []any{"/"}))
	if resp["status"] != int64(200) || resp["body"] != "secure" {
		t.Fatalf("response = %v", resp)
	}
	if serverName != "scanner-fixture.test" || host != "scanner-fixture.test:"+strconv.Itoa(int(port)) {
		t.Fatalf("SNI=%q Host=%q", serverName, host)
	}
	facts, ok := resp["tls"].(map[string]any)
	if !ok || facts["verified"] != false || facts["subject"] == "" || facts["not_after"] == "" {
		t.Fatalf("tls facts = %#v", resp["tls"])
	}

	// An IP host sends no SNI.
	ipTarget := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
	responseMap(t)(client.Get(context.Background(), ipTarget, []any{"/"}))
	if serverName != "" {
		t.Fatalf("SNI sent for IP host: %q", serverName)
	}
}

func TestHTTPRequestsStayOnTheTargetEndpoint(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits.Add(1) }))
	defer other.Close()
	otherIP, otherPort := endpoint(t, other)
	otherAddr := net.JoinHostPort(otherIP, strconv.Itoa(int(otherPort)))

	var targetHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		http.Redirect(w, r, "http://"+otherAddr+"/landing", http.StatusFound)
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	t.Setenv("HTTP_PROXY", "http://"+otherAddr)
	t.Setenv("HTTPS_PROXY", "http://"+otherAddr)
	client := newTestClient(t)
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

	for _, path := range []string{"http://" + otherAddr + "/", "//" + otherAddr + "/", otherAddr, "/#frag", "/a b", `/a\b`, ""} {
		if _, err := client.Get(context.Background(), target, []any{path}); err == nil {
			t.Errorf("path %q was accepted", path)
		}
	}
	// Explicit Host header overrides the virtual host while still dialing the target endpoint.
	resp := responseMap(t)(client.Get(context.Background(), target, []any{"/", map[string]any{"Host": otherAddr}}))
	if resp["status"] != int64(http.StatusFound) {
		t.Fatalf("status = %v", resp["status"])
	}
	// Redirects are returned as evidence, not followed; no proxy is used.
	resp = responseMap(t)(client.Get(context.Background(), target, []any{"/"}))
	if resp["status"] != int64(http.StatusFound) {
		t.Fatalf("status = %v", resp["status"])
	}
	if targetHits.Load() != 2 || otherHits.Load() != 0 {
		t.Fatalf("target hits=%d other hits=%d", targetHits.Load(), otherHits.Load())
	}
	// UDP or port-less targets are refused.
	for _, bad := range []sdk.Target{
		{Host: ip, IP: ip, Port: port, Protocol: "udp"},
		{Host: ip, IP: ip, Protocol: "tcp"},
	} {
		if _, err := client.Get(context.Background(), bad, []any{"/"}); err == nil {
			t.Errorf("target %+v accepted", bad)
		}
	}
}

// Two targets sharing a logical Host and port but with different IPs must
// never share a pooled connection.
func TestHTTPConnectionPoolsArePartitionedByConnectionIP(t *testing.T) {
	first := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("first")) }))
	first.Start()
	defer first.Close()
	_, port := endpoint(t, first)
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
	if err != nil {
		t.Skipf("127.0.0.2 unavailable: %v", err)
	}
	second := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("second")) }))
	second.Listener.Close()
	second.Listener = listener
	second.Start()
	defer second.Close()

	client := newTestClient(t)
	for i := 0; i < 3; i++ {
		for ip, want := range map[string]string{"127.0.0.1": "first", "127.0.0.2": "second"} {
			target := sdk.Target{Host: "shared.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
			resp := responseMap(t)(client.Get(context.Background(), target, []any{"/"}))
			if resp["body"] != want {
				t.Fatalf("request for %s reached %v", ip, resp["body"])
			}
		}
	}
}

func TestHTTPBodyLimitTruncatesFailOpen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", int(defaultMaxBodyBytes)+128)))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client := newTestClient(t)
	resp := responseMap(t)(client.Get(context.Background(), sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, []any{"/"}))
	if resp["truncated"] != true {
		t.Fatalf("expected truncated=true, got %#v", resp["truncated"])
	}
	if body, ok := resp["body"].(string); !ok || int64(len(body)) != defaultMaxBodyBytes {
		t.Fatalf("body len = %d, want %d", len(body), defaultMaxBodyBytes)
	}
}

func TestHTTPPostPutPatchAndSelfSignedTCPExchange(t *testing.T) {
	var methods []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.Method))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client := newTestClient(t)
	target := sdk.Target{Host: "self-signed.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}

	for _, tc := range []struct {
		method string
		fn     sdk.Function
	}{
		{"POST", client.Post},
		{"PUT", client.Put},
		{"PATCH", client.Patch},
	} {
		resp := responseMap(t)(tc.fn(context.Background(), target, []any{"/submit", "payload", map[string]any{"Content-Type": "text/plain"}}))
		if resp["body"] != "ok:"+tc.method {
			t.Fatalf("%s body = %v", tc.method, resp["body"])
		}
	}
	if !slices.Equal(methods, []string{"POST", "PUT", "PATCH"}) {
		t.Fatalf("methods = %v", methods)
	}

	// Raw tcp.exchange over self-signed TLS must also bypass certificate verification.
	rawResp := responseMap(t)(TCPExchange(context.Background(), target, []any{"GET / HTTP/1.0\r\nHost: self-signed.test\r\n\r\n"}))
	if data, ok := rawResp["data"].(string); !ok || !strings.Contains(data, "ok:GET") {
		t.Fatalf("tcp.exchange over self-signed TLS = %#v", rawResp)
	}
	tlsInfo, ok := rawResp["tls"].(map[string]any)
	if !ok || tlsInfo["verified"] != false || tlsInfo["subject"] == "" {
		t.Fatalf("tcp.exchange tls facts = %#v", rawResp["tls"])
	}
}

func TestRegistryAndGrants(t *testing.T) {
	client := newTestClient(t)
	functions := Functions(client)
	var names []string
	for name := range functions {
		names = append(names, name)
	}
	slices.Sort(names)
	wantAll := []string{
		"amqp.negotiate",
		"clock.millis",
		"dns.axfr_summary",
		"dns.chaos_txt",
		"dns.dane_smtp_check",
		"dns.dnssec_rrset",
		"dns.ds_check",
		"dns.query",
		"dns.recursion_probe",
		"dns.zonemd_verify",
		"dtls.wire_probe",
		"http.get",
		"http.head",
		"http.patch",
		"http.post",
		"http.put",
		"ipsec.ike_probe",
		"ldap.anon_search",
		"ldap.rootdse",
		"mail.capabilities",
		"net.legacy_probe",
		"rdp.negotiate",
		"smb.negotiate",
		"smb.negotiate_v1",
		"ssh.handshake",
		"tcp.exchange",
		"tds.prelogin",
		"tls.certificate_chain",
		"tls.negotiation",
		"tls.wire_probe",
		"udp.exchange",
		"vmware.about",
		"xmpp.features",
	}
	if !slices.Equal(names, wantAll) {
		t.Fatalf("registered = %v", names)
	}
	for _, tc := range []struct {
		requested []string
		want      []string
	}{
		{nil, []string{}},
		{[]string{}, []string{}},
		{[]string{"unknown.cap", "exec.shell"}, []string{}},
		{wantAll, wantAll},
		{[]string{"http.post", "udp.exchange"}, []string{"http.post", "udp.exchange"}},
		{[]string{" tcp.exchange ", "http.get", "http.get", "unknown.cap"}, []string{"http.get", "tcp.exchange"}},
	} {
		got := grantCapabilities(tc.requested, functions)
		if got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("grant(%v) = %#v, want %#v", tc.requested, got, tc.want)
		}
	}
}

func TestHTTPUTF8SanitizationAndMidRuneTruncation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["X-Legacy"] = []string{"ok\xffvalue"}
		if r.URL.Path == "/midrune" {
			// Place a 4-byte rune across boundary 64.
			_, _ = w.Write([]byte(strings.Repeat("a", 62) + "𐐀tail"))
			return
		}
		_, _ = w.Write([]byte("head\xff\xfe" + "tail"))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client, err := NewHTTPClient(HTTPOptions{MaxBodyBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}

	resp := responseMap(t)(client.Get(context.Background(), target, []any{"/"}))
	body, _ := resp["body"].(string)
	if !utf8.ValidString(body) || !strings.Contains(body, "head") || !strings.Contains(body, "tail") {
		t.Fatalf("body = %q", body)
	}
	hdrs := resp["headers"].(map[string]any)
	val := hdrs["x-legacy"].([]any)[0].(string)
	if !utf8.ValidString(val) {
		t.Fatalf("header value is invalid UTF-8: %q", val)
	}

	mid := responseMap(t)(client.Get(context.Background(), target, []any{"/midrune"}))
	midBody, _ := mid["body"].(string)
	if mid["truncated"] != true || !utf8.ValidString(midBody) || len(midBody) != 62 {
		t.Fatalf("midrune body=%q len=%d truncated=%v", midBody, len(midBody), mid["truncated"])
	}
}

func TestHTTPDefaultUserAgentAndSchemeFallback(t *testing.T) {
	var seenUA string
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUA = r.UserAgent()
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer tlsServer.Close()
	tlsIP, tlsPort := endpoint(t, tlsServer)

	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plain-ok"))
	}))
	defer plainServer.Close()
	plainIP, plainPort := endpoint(t, plainServer)

	client := newTestClient(t)

	// target.TLS=false hitting HTTPS server falls back to https.
	resp := responseMap(t)(client.Get(context.Background(), sdk.Target{Host: tlsIP, IP: tlsIP, Port: tlsPort, Protocol: "tcp", State: "open", TLS: false}, []any{"/"}))
	if resp["body"] != "tls-ok" || seenUA != defaultUserAgent {
		t.Fatalf("plain->tls fallback = %v, ua=%q", resp, seenUA)
	}

	// Custom User-Agent is preserved.
	responseMap(t)(client.Get(context.Background(), sdk.Target{Host: tlsIP, IP: tlsIP, Port: tlsPort, Protocol: "tcp", State: "open", TLS: true}, []any{"/", map[string]any{"User-Agent": "CustomUA/2"}}))
	if seenUA != "CustomUA/2" {
		t.Fatalf("custom UA = %q", seenUA)
	}

	// target.TLS=true hitting plain HTTP server falls back to http.
	resp = responseMap(t)(client.Get(context.Background(), sdk.Target{Host: plainIP, IP: plainIP, Port: plainPort, Protocol: "tcp", State: "open", TLS: true}, []any{"/"}))
	if resp["body"] != "plain-ok" {
		t.Fatalf("tls->plain fallback = %v", resp)
	}
}

func ExampleFunctions() {
	client, _ := NewHTTPClient(HTTPOptions{})
	defer client.Close()
	_, available := Functions(client)["http.get"]
	fmt.Println(available)
	// Output: true
}

func TestHTTPGetSelectedOrigin(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, hostClass := range []string{"dns", "ip", "unknown"} {
			t.Run(fmt.Sprintf("tls=%t/%s", secure, hostClass), func(t *testing.T) {
				var requests atomic.Int32
				var connections atomic.Int32
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if r.Method != http.MethodGet || r.URL.RequestURI() != "/" || !r.Close ||
						r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						t.Errorf("unexpected request: %s %s (close=%t)", r.Method, r.URL, r.Close)
					}
					w.Header().Set("Location", "/do-not-follow")
					w.WriteHeader(http.StatusFound)
				}))
				server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						connections.Add(1)
					}
				}
				scheme := "http"
				if secure {
					server.StartTLS()
					scheme = "https"
				} else {
					server.Start()
				}
				defer server.Close()
				ip, port := endpoint(t, server)
				host := map[string]string{"dns": "fixture.example", "ip": ip, "unknown": "127.1"}[hostClass]
				target := sdk.Target{Host: host, IP: ip, Port: port, Protocol: "tcp", TLS: secure}
				client := newTestClient(t)
				for i := 0; i < 2; i++ {
					before := time.Now()
					resp := responseMap(t)(client.Get(t.Context(), target, []any{"/", "selected-origin"}))
					origin, ok := resp["origin"].(map[string]any)
					if resp["status"] != int64(http.StatusFound) || !ok || origin["scheme"] != scheme ||
						origin["host_class"] != hostClass || origin["headers_complete"] != true {
						t.Fatalf("response status=%v origin=%#v", resp["status"], resp["origin"])
					}
					stamp, _ := origin["observed_at"].(string)
					observed, err := time.Parse(time.RFC3339Nano, stamp)
					if err != nil || observed.Location() != time.UTC || observed.Before(before) || observed.After(time.Now()) {
						t.Fatalf("expected local UTC observation time, got %q (%v)", stamp, err)
					}
				}
				if requests.Load() != 2 || connections.Load() != 2 {
					t.Fatalf("requests=%d connections=%d", requests.Load(), connections.Load())
				}
			})
		}
	}
}

func TestHTTPGetSelectedOriginDoesNotChangeScheme(t *testing.T) {
	var requests atomic.Int32
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	ip, port := endpoint(t, server)
	target := sdk.Target{Host: "fixture.example", IP: ip, Port: port, Protocol: "tcp"}
	client := newTestClient(t)
	resp := responseMap(t)(client.Get(t.Context(), target, []any{"/", "selected-origin"}))
	origin := resp["origin"].(map[string]any)
	if resp["status"] != int64(http.StatusBadRequest) || origin["scheme"] != "http" ||
		connections.Load() != 1 || requests.Load() != 0 {
		t.Fatalf("response=%#v connections=%d application requests=%d", resp, connections.Load(), requests.Load())
	}
}

func TestHTTPPostSelectedOriginJSON(t *testing.T) {
	const body = `{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}`
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/selected" || !r.Close ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected request: %s %s close=%t", r.Method, r.URL, r.Close)
		}
		var got strings.Builder
		if _, err := io.Copy(&got, r.Body); err != nil || got.String() != body {
			t.Errorf("body=%q error=%v", got.String(), err)
		}
		w.Header().Set("Location", "/not-selected")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	target := sdk.Target{Host: "fixture.example", IP: ip, Port: port, Protocol: "tcp", TLS: true}
	client := newTestClient(t)
	args := []any{"/selected", body, "selected-origin-json"}
	resp := responseMap(t)(client.Post(t.Context(), target, args))
	origin := resp["origin"].(map[string]any)
	if resp["status"] != int64(http.StatusFound) || origin["scheme"] != "https" ||
		origin["headers_complete"] != true || origin["observed_at"] == "" || requests.Load() != 1 {
		t.Fatalf("response=%#v requests=%d", resp, requests.Load())
	}
	target.TLS = false
	resp = responseMap(t)(client.Post(t.Context(), target, args))
	if resp["status"] != int64(http.StatusBadRequest) || requests.Load() != 1 {
		t.Fatalf("scheme mismatch response=%#v requests=%d", resp, requests.Load())
	}
}

func TestHTTPSelectedOriginModes(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<!doctype html><title>Fixture</title>")
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	target := sdk.Target{Host: "fixture.example", IP: ip, Port: port, Protocol: "tcp", TLS: true}
	client := newTestClient(t)
	for mode, classification := range map[string]string{
		"selected-origin-password-form": "password_form_action",
		"selected-origin-mixed-content": "mixed_active",
	} {
		resp := responseMap(t)(client.Get(t.Context(), target, []any{"/", mode}))
		origin, _ := resp["origin"].(map[string]any)
		stamp, _ := origin["observed_at"].(string)
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil || resp[classification] == nil {
			t.Fatalf("%s: expected receipt timestamp and %s, got %#v", mode, classification, resp)
		}
	}
	if result, err := client.Get(t.Context(), target, []any{"/", "selected-origin-json"}); err == nil || result != nil {
		t.Fatalf("GET with POST mode: result=%#v err=%v", result, err)
	}
	if result, err := client.Post(t.Context(), target, []any{"/", "{}", "selected-origin"}); err == nil || result != nil {
		t.Fatalf("POST with GET mode: result=%#v err=%v", result, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests=%d, want 2", got)
	}
}
