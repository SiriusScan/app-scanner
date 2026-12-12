package scribe

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/vmwarecap"
)

const testESXiAboutXML = `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25">
<returnval>
<rootFolder type="Folder">ha-folder-root</rootFolder>
<about>
<name>VMware ESXi</name>
<fullName>VMware ESXi 7.0.3 build-24784741</fullName>
<vendor>VMware, Inc.</vendor>
<version>7.0.3</version>
<build>24784741</build>
<localeVersion>INTL</localeVersion>
<localeBuild>000</localeBuild>
<osType>vmnix-x86</osType>
<productLineId>embeddedEsx</productLineId>
<apiType>HostAgent</apiType>
<apiVersion>7.0.3.0</apiVersion>
<licenseProductName>VMware ESX Server</licenseProductName>
<licenseProductVersion>7.0</licenseProductVersion>
</about>
</returnval>
</RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>`

func TestVMwareAboutSelfSignedHTTPSAndControls(t *testing.T) {
	t.Run("self-signed HTTPS ESXi responder receives one fixed credential-free POST /sdk", func(t *testing.T) {
		var reqCount atomic.Int64
		var gotBody []byte
		var gotAction, gotAuth, gotCookie, gotPath string

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			gotPath = r.URL.RequestURI()
			gotAction = r.Header.Get("SOAPAction")
			gotAuth = r.Header.Get("Authorization")
			gotCookie = r.Header.Get("Cookie")
			gotBody, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(testESXiAboutXML))
		}))
		defer srv.Close()

		ip, port := endpoint(t, srv)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
		raw, err := VMwareAbout(context.Background(), target, nil)
		if err != nil {
			t.Fatalf("VMwareAbout failed: %v", err)
		}
		if reqCount.Load() != 1 {
			t.Fatalf("expected 1 request, got %d", reqCount.Load())
		}
		if gotPath != "/sdk" || gotAction != vmwarecap.SOAPAction || gotAuth != "" || gotCookie != "" {
			t.Fatalf("unexpected request metadata: path=%q action=%q auth=%q cookie=%q", gotPath, gotAction, gotAuth, gotCookie)
		}
		if !bytes.Equal(gotBody, vmwarecap.CanonicalRequest()) {
			t.Fatalf("unexpected SOAP body: %s", gotBody)
		}
		m := raw.(map[string]any)
		if m["observation_complete"] != true || m["transport_encrypted"] != true ||
			m["product_line_id"] != "embeddedEsx" || m["api_type"] != "HostAgent" ||
			m["version"] != "7.0.3" || m["build"] != "24784741" {
			t.Fatalf("unexpected result: %#v", m)
		}
	})

	t.Run("redirect is not followed and arguments are rejected", func(t *testing.T) {
		var reqCount atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			http.Redirect(w, r, "https://127.0.0.1/sdk", http.StatusFound)
		}))
		defer srv.Close()

		ip, port := endpoint(t, srv)
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: false}
		raw, err := VMwareAbout(context.Background(), target, nil)
		if err != nil {
			t.Fatalf("unexpected error on redirect: %v", err)
		}
		if reqCount.Load() != 1 {
			t.Fatalf("expected 1 request, got %d", reqCount.Load())
		}
		m := raw.(map[string]any)
		if m["observation_complete"] != false || m["failure_reason"] != "http_redirect" {
			t.Fatalf("unexpected redirect result: %#v", m)
		}
		if _, err := VMwareAbout(context.Background(), target, []any{"unexpected"}); err == nil {
			t.Fatal("expected error for unexpected argument")
		}
	})
}
