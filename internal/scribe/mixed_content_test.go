package scribe

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestSelectedOriginMixedContent(t *testing.T) {
	const active = `<script src="http://assets.example/private-source.js"></script>`
	tests := []struct {
		name    string
		body    string
		headers http.Header
		want    string
		counts  map[string]any
		clear   bool
		status  int
	}{
		{"active categories and resolved base", `<!doctype html><head><base href="http://assets.example/"><base href="https://ignored.example/">
			<script src="relative.js"></script><script type="module" src="//cdn.example/private-source.js"></script>
			<link rel="stylesheet" href="main.css"></head><body><iframe src="inner"></iframe></body>`, nil, "declared",
			map[string]any{"script": int64(2), "stylesheet": int64(1), "frame": int64(1)}, false, 200},
		{"relative and network path use HTTPS", `<script src="relative.js"></script><link rel="stylesheet" href="//cdn.example/site.css">`, nil, "absent", nil, false, 200},
		{"loopback and localhost are trustworthy", `<script src="http://127.0.0.2/a.js"></script><script src="http://[::1]/b.js"></script>
			<script src="http://foo.localhost./c.js"></script>`, nil, "absent", nil, false, 200},
		{"inert HTML, data scripts and legacy alternative", `<!-- <script src="http://cdn.example/a"></script> -->
			<template><base href="http://cdn.example/"><script src="http://cdn.example/b"></script></template>
			<noscript><script src="http://cdn.example/c"></script></noscript><script type="application/json" src="http://cdn.example/d"></script>
			<script nomodule src="http://cdn.example/e"></script><iframe srcdoc="" src="http://cdn.example/f"></iframe>`, nil, "absent", nil, false, 200},
		{"literal HTTP survives HTTPS base", `<base href="https://cdn.example/">` + active, nil, "declared", map[string]any{"script": int64(1)}, false, 200},
		{"late base makes relative fetch timing ambiguous", `<script src="relative.js"></script><base href="http://cdn.example/">`, nil, "unknown", nil, false, 200},
		{"CSP may block base", `<base href="http://cdn.example/">` + active, http.Header{"Content-Security-Policy": {"base-uri 'self'"}}, "unknown", nil, false, 200},
		{"enforcing CSP upgrades requests", active, http.Header{"Content-Security-Policy": {"default-src 'self'; Upgrade-Insecure-Requests"}}, "upgraded", nil, false, 200},
		{"early enforcing meta upgrades requests", `<head><meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">` + active + "</head>", nil, "upgraded", nil, false, 200},
		{"late enforcing meta leaves order uncertain", `<head>` + active + `<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"></head>`, nil, "unknown", nil, false, 200},
		{"report-only cannot upgrade requests", active, http.Header{"Content-Security-Policy-Report-Only": {"upgrade-insecure-requests"}}, "declared", map[string]any{"script": int64(1)}, false, 200},
		{"blocking policy retains declaration", active, http.Header{"Content-Security-Policy": {"block-all-mixed-content; script-src 'none'"}}, "declared", map[string]any{"script": int64(1)}, false, 200},
		{"wrong transport", active, nil, "unknown", nil, true, 200},
		{"redirect", active, http.Header{"Location": {"https://other.invalid/"}}, "unknown", nil, false, 302},
		{"partial status", active, nil, "unknown", nil, false, 206},
		{"oversized document", active + strings.Repeat(" ", htmlBodyLimit), nil, "unknown", nil, false, 200},
		{"encoded document", active, http.Header{"Content-Encoding": {"gzip"}}, "unknown", nil, false, 200},
		{"opaque base", `<base href="data:text/html,unsupported">` + active, nil, "unknown", nil, false, 200},
		{"unsupported nested document", `<iframe srcdoc="<script src=http://assets.example/script.js></script>"></iframe>`, nil, "unknown", nil, false, 200},
		{"foreign script", `<svg><script href="http://assets.example/script.js"></script></svg>`, nil, "unknown", nil, false, 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/selected/document" || !r.Close {
					t.Errorf("unexpected request: %s %s close=%t", r.Method, r.URL, r.Close)
				}
				for name, values := range tc.headers {
					w.Header()[name] = values
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("X-Mixed-Active", "forged")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			if tc.clear {
				server.Start()
			} else {
				server.StartTLS()
			}
			defer server.Close()
			ip, port := endpoint(t, server)
			target := sdk.Target{Host: "document.example", IP: ip, Port: port, Protocol: "tcp", TLS: !tc.clear}
			response := responseMap(t)(newTestClient(t).Get(t.Context(), target, []any{"/selected/document", "selected-origin-mixed-content"}))
			got := response["mixed_active"].(map[string]any)
			expected := map[string]any{"state": tc.want}
			if len(tc.counts) != 0 {
				expected["counts"] = tc.counts
			}
			if requests.Load() != 1 || !reflect.DeepEqual(got, expected) {
				t.Fatalf("assertions: requests=%d summary=%#v want=%#v", requests.Load(), got, expected)
			}
			serialized, err := json.Marshal(got)
			if err != nil || strings.Contains(string(serialized), "://") || strings.Contains(string(serialized), "private-source") {
				t.Fatalf("summary exposed a URL: %s error=%v", serialized, err)
			}
		})
	}
}
