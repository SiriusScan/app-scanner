package scribe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestHTTPSelectedOriginPasswordForm(t *testing.T) {
	const input = `<input type="password" name="wire-sentinel">`
	for _, tc := range []struct {
		name, body, want string
		tls              bool
	}{
		{"clear-default", "<form>" + input + "</form>", "http", false},
		{"tls-default-ignores-base", `<base href="http://example.test/"><form action="">` + input + "</form>", "absent", true},
		{"clear-base", `<base href="http://example.test/"><base href="https://example.test/"><form action="submit?private">` + input + "</form>", "http", true},
		{"tls-base", `<base href="https://example.test/"><form action="/submit">` + input + "</form>", "absent", false},
		{"clear-absolute", `<form action="&#104;ttp://example.test/login">` + input + "</form>", "http", true},
		{"scheme-relative", `<form action="//example.test/login">` + input + "</form>", "absent", true},
		{"explicit-owner", `<input type=password form=test name=sentinel><form id=test></form>`, "http", false},
		{"non-form-id-owner", `<p id=test></p><input type=password form=test name=sentinel><form id=test></form>`, "absent", false},
		{"invalid-base", `<base href="file:///test"><form action="/x">` + input + "</form>", "unknown", false},
		{"ambiguous-url", `<form action="http:relative">` + input + "</form>", "unknown", true},
		{"invalid-authority", `<form action="http://example.test:65536/">` + input + "</form>", "unknown", true},
		{"invalid-bracketed-authority", `<form action="http://[example.test]/">` + input + "</form>", "unknown", true},
		{"invalid-zone-authority", `<form action="http://[fe80::1%25zone]/">` + input + "</form>", "unknown", true},
		{"submit-override", "<form>" + input + `<button formaction="https://example.test"></button></form>`, "unknown", false},
		{"dialog", `<form method="dialog">` + input + "</form>", "absent", false},
		{"disabled-fieldset", "<form><fieldset disabled>" + input + "</fieldset></form>", "absent", false},
		{"legend-exception", "<form><fieldset disabled><legend>" + input + "</legend></fieldset></form>", "http", false},
		{"inert", "<template><form>" + input + "</form></template><script>'<form>" + input + "</form>'</script>", "absent", false},
		{"oversized", strings.Repeat(" ", passwordFormBodyLimit) + "<form>" + input + "</form>", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.URL.RequestURI() != "/account" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" ||
					r.Header.Get("Cookie") != "" {
					t.Errorf("unexpected wire request")
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				// A representation hint cannot alter the page URL used for resolution.
				w.Header().Set("Content-Location", "http://example.test/hint")
				_, _ = w.Write([]byte(tc.body))
			})
			server := httptest.NewUnstartedServer(handler)
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, port := endpoint(t, server)
			client := newTestClient(t)
			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", TLS: tc.tls}
			resp := responseMap(t)(client.Get(context.Background(), target, []any{"/account", "selected-origin-password-form"}))
			if got := resp["password_form_action"]; got != tc.want {
				t.Errorf("form action state = %v, want %s", got, tc.want)
			}
			if got := requests.Load(); got != 1 {
				t.Errorf("sent %d requests, want 1", got)
			}
		})
	}
}
