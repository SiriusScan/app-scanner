package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

// makeTestRSASPKIBase64 builds a valid ASN.1 DER SubjectPublicKeyInfo for an
// RSA public key whose modulus N has the exact requested bit length.
func makeTestRSASPKIBase64(t *testing.T, bits int) string {
	t.Helper()
	// Set the top bit (bits-1) and bottom bit (0) so N is odd with exact BitLen() == bits.
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(0x55555555))
	n.SetBit(n, 0, 1)
	pub := &rsa.PublicKey{N: n, E: 65537}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal %d-bit RSA SPKI: %v", bits, err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestInspectDKIMKeyRecordAndLoopbackDNS(t *testing.T) {
	rsa512 := makeTestRSASPKIBase64(t, 512)
	rsa1023 := makeTestRSASPKIBase64(t, 1023)
	rsa1024 := makeTestRSASPKIBase64(t, 1024)
	rsa2048 := makeTestRSASPKIBase64(t, 2048)

	// Raw PKCS#1 (missing SubjectPublicKeyInfo wrapper -> malformed per RFC 6376 §3.6.1).
	n512 := new(big.Int).Lsh(big.NewInt(1), 511)
	n512.SetBit(n512, 0, 1)
	pkcs1Raw := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n512, E: 65537}))

	// ECDSA SPKI placed inside a k=rsa record -> key_type_mismatch.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecB64 := base64.StdEncoding.EncodeToString(ecDER)

	// Valid Ed25519 32-byte public key (RFC 8463).
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edB64 := base64.StdEncoding.EncodeToString(edPub)

	cases := []struct {
		name      string
		raw       []byte
		wantState string
		wantBits  int64
		wantAlg   string
		wantCode  string
	}{
		{name: "valid 512-bit RSA explicit v and k", raw: []byte("v=DKIM1; k=rsa; p=" + rsa512 + ";"), wantState: "valid_rsa", wantBits: 512, wantAlg: "rsa", wantCode: "ok"},
		{name: "valid 1023-bit RSA default v and k with FWS", raw: []byte("p=" + rsa1023[:20] + " \t " + rsa1023[20:]), wantState: "valid_rsa", wantBits: 1023, wantAlg: "rsa", wantCode: "ok"},
		{name: "valid 1024-bit RSA boundary", raw: []byte("v=DKIM1; k=rsa; t=y:s; s=email; h=sha256; p=" + rsa1024), wantState: "valid_rsa", wantBits: 1024, wantAlg: "rsa", wantCode: "ok"},
		{name: "valid 2048-bit RSA", raw: []byte("v=DKIM1; p=" + rsa2048), wantState: "valid_rsa", wantBits: 2048, wantAlg: "rsa", wantCode: "ok"},
		{name: "revoked empty p RSA", raw: []byte("v=DKIM1; k=rsa; p="), wantState: "revoked", wantAlg: "rsa", wantCode: "empty_p"},
		{name: "revoked empty p ed25519", raw: []byte("v=DKIM1; k=ed25519; p=   "), wantState: "revoked", wantAlg: "ed25519", wantCode: "empty_p"},
		{name: "non-RSA valid ed25519", raw: []byte("v=DKIM1; k=ed25519; p=" + edB64), wantState: "non_rsa", wantAlg: "ed25519", wantCode: "non_rsa_ed25519"},
		{name: "non-email service type", raw: []byte("v=DKIM1; k=rsa; s=other; p=" + rsa512), wantState: "non_email_service", wantAlg: "rsa", wantCode: "service_not_email"},
		{name: "malformed invalid ed25519 length", raw: []byte("v=DKIM1; k=ed25519; p=AAAA"), wantState: "malformed", wantCode: "invalid_ed25519_key"},
		{name: "malformed raw PKCS1 not SPKI", raw: []byte("v=DKIM1; k=rsa; p=" + pkcs1Raw), wantState: "malformed", wantCode: "invalid_spki"},
		{name: "malformed ECDSA SPKI under k=rsa", raw: []byte("v=DKIM1; k=rsa; p=" + ecB64), wantState: "malformed", wantCode: "key_type_mismatch"},
		{name: "malformed missing p tag", raw: []byte("v=DKIM1; k=rsa; s=email"), wantState: "malformed", wantCode: "missing_p"},
		{name: "malformed v not first", raw: []byte("k=rsa; v=DKIM1; p=" + rsa512), wantState: "malformed", wantCode: "v_must_be_first"},
		{name: "malformed wrong v case", raw: []byte("v=dkim1; k=rsa; p=" + rsa512), wantState: "malformed", wantCode: "invalid_version"},
		{name: "malformed duplicate p tag", raw: []byte("v=DKIM1; p=" + rsa512 + "; p=" + rsa1024), wantState: "malformed", wantCode: "duplicate_tag_p"},
		{name: "malformed empty middle tag", raw: []byte("v=DKIM1;; k=rsa; p=" + rsa512), wantState: "malformed", wantCode: "empty_tag"},
		{name: "malformed bad base64", raw: []byte("v=DKIM1; k=rsa; p=%%%not-base64%%%"), wantState: "malformed", wantCode: "invalid_base64_char"},
		{name: "malformed non-UTF8", raw: []byte("v=DKIM1; p=\xff\xfe"), wantState: "malformed", wantCode: "non_utf8"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectDKIMKeyRecord(tc.raw)
			if got["state"] != tc.wantState || got["detail_code"] != tc.wantCode {
				t.Fatalf("got %#v, want state=%q code=%q", got, tc.wantState, tc.wantCode)
			}
			if tc.wantBits > 0 && got["key_bits"] != tc.wantBits {
				t.Fatalf("key_bits = %#v, want %d", got["key_bits"], tc.wantBits)
			}
			if tc.wantAlg != "" && got["key_algorithm"] != tc.wantAlg {
				t.Fatalf("key_algorithm = %#v, want %q", got["key_algorithm"], tc.wantAlg)
			}
		})
	}

	// Verify dns.query attaches dkim metadata on <selector>._domainkey.<domain> queries
	// and concatenates multi-chunk TXT strings before computing modulus bits.
	ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
		half := len(rsa512) / 2
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.TXTResource{TXT: []string{"v=DKIM1; k=rsa; p=" + rsa512[:half], rsa512[half:]}},
			}},
		}
		wire, _ := resp.Pack()
		return wire
	})
	target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
	res := responseMap(t)(DNSQuery(context.Background(), target, []any{"s1._domainkey.example.test", "TXT"}))
	recs := res["records"].([]any)
	dkim := recs[0].(map[string]any)["dkim"].(map[string]any)
	if dkim["state"] != "valid_rsa" || dkim["key_bits"] != int64(512) || dkim["key_algorithm"] != "rsa" {
		t.Fatalf("unexpected loopback dkim result: %#v", dkim)
	}
}
