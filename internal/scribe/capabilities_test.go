package scribe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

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
	if _, err := client.Get(context.Background(), target, []any{"/", map[string]any{"Host": otherAddr}}); err == nil {
		t.Error("reserved Host header was accepted")
	}
	// Redirects are returned as evidence, not followed; no proxy is used.
	resp := responseMap(t)(client.Get(context.Background(), target, []any{"/"}))
	if resp["status"] != int64(http.StatusFound) {
		t.Fatalf("status = %v", resp["status"])
	}
	if targetHits.Load() != 1 || otherHits.Load() != 0 {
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

func TestHTTPBodyLimitIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", int(defaultMaxBodyBytes)+1)))
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	client := newTestClient(t)
	_, err := client.Get(context.Background(), sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp"}, []any{"/"})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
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
	if !slices.Equal(names, []string{"http.get", "http.head", "tcp.exchange"}) {
		t.Fatalf("registered = %v", names)
	}
	for _, tc := range []struct {
		requested []string
		want      []string
	}{
		{nil, []string{}},
		{[]string{"http.post", "udp.exchange"}, []string{}},
		{[]string{"tcp.exchange", "http.get", "http.get", "http.put"}, []string{"http.get", "tcp.exchange"}},
	} {
		got := grantCapabilities(tc.requested, functions)
		if got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("grant(%v) = %#v, want %v", tc.requested, got, tc.want)
		}
	}
}

func ExampleFunctions() {
	client, _ := NewHTTPClient(HTTPOptions{})
	defer client.Close()
	fmt.Println(len(Functions(client)))
	// Output: 3
}
