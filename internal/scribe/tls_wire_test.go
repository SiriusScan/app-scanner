package scribe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
)

func tlsWireTestStartTCPServer(t *testing.T, handler func(net.Conn)) (sdk.Target, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handler(c)
			}(conn)
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("parse port: %v", err)
	}
	target := sdk.Target{
		Host:     host,
		IP:       host,
		Port:     uint16(port),
		Protocol: "tcp",
		State:    "open",
		TLS:      true,
	}
	cleanup := func() {
		_ = ln.Close()
		<-done
	}
	t.Cleanup(cleanup)
	return target, cleanup
}

func tlsWireTestSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tls-wire-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"tls-wire-test.local", "override.example.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func tlsWireTestStartGoTLSServer(t *testing.T, cfg *tls.Config, onHello func(*tls.ClientHelloInfo)) sdk.Target {
	t.Helper()
	if len(cfg.Certificates) == 0 {
		cfg.Certificates = []tls.Certificate{tlsWireTestSelfSignedCert(t)}
	}
	if onHello != nil {
		orig := cfg.GetConfigForClient
		cfg.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			onHello(hi)
			if orig != nil {
				return orig(hi)
			}
			return nil, nil
		}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				tc := c.(*tls.Conn)
				_ = tc.Handshake()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return sdk.Target{
		Host:     host,
		IP:       host,
		Port:     uint16(port),
		Protocol: "tcp",
		State:    "open",
		TLS:      true,
	}
}

func tlsWireTestReadClientHello(conn net.Conn) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0]&0x80 != 0 {
		recLen := (int(hdr[0]&0x7f) << 8) | int(hdr[1])
		if recLen < 3 {
			return hdr[:], nil
		}
		rest := make([]byte, recLen-3)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return nil, err
		}
		return append(hdr[:], rest...), nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return append(hdr[:], body...), nil
}

func tlsWireTestBuildTLSRecord(contentType byte, version uint16, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = contentType
	binary.BigEndian.PutUint16(out[1:3], version)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func tlsWireTestBuildHandshakeMsg(hsType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = hsType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func tlsWireTestBuildServerHelloMsg(version uint16, cipher uint16, compMethod byte, renegInfo bool, tls13SupportedVer uint16) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, version)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session_id len
	body = binary.BigEndian.AppendUint16(body, cipher)
	body = append(body, compMethod)

	var exts []byte
	if renegInfo {
		exts = binary.BigEndian.AppendUint16(exts, tlsWireExtRenegotiationInfo)
		exts = binary.BigEndian.AppendUint16(exts, 1)
		exts = append(exts, 0x00)
	}
	if tls13SupportedVer != 0 {
		exts = binary.BigEndian.AppendUint16(exts, tlsWireExtSupportedVersions)
		exts = binary.BigEndian.AppendUint16(exts, 2)
		exts = binary.BigEndian.AppendUint16(exts, tls13SupportedVer)
	}
	if len(exts) > 0 {
		body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
		body = append(body, exts...)
	}
	return tlsWireTestBuildHandshakeMsg(tlsWireHandshakeServerHello, body)
}

func tlsWireTestBuildDHEServerKeyExchangeMsg(dhP []byte) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, uint16(len(dhP)))
	body = append(body, dhP...)
	g := []byte{0x02}
	body = binary.BigEndian.AppendUint16(body, uint16(len(g)))
	body = append(body, g...)
	ys := make([]byte, 32)
	ys[0] = 0x42
	body = binary.BigEndian.AppendUint16(body, uint16(len(ys)))
	body = append(body, ys...)
	// Append dummy signature bytes (algorithm + len + sig)
	body = append(body, 0x04, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef)
	return tlsWireTestBuildHandshakeMsg(tlsWireHandshakeServerKeyExchange, body)
}

func tlsWireTestBuildSSL2ServerHello(serverVer uint16, cert []byte, cipherSpecs [][3]byte) []byte {
	connID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	cipherLen := len(cipherSpecs) * 3
	payloadLen := 11 + len(cert) + cipherLen + len(connID)
	buf := make([]byte, 2+payloadLen)
	buf[0] = 0x80 | byte((payloadLen>>8)&0x7f)
	buf[1] = byte(payloadLen & 0xff)
	buf[2] = tlsWireSSL2MsgServerHello
	buf[3] = 0x00 // session_id_hit
	buf[4] = 0x01 // certificate_type
	binary.BigEndian.PutUint16(buf[5:7], serverVer)
	binary.BigEndian.PutUint16(buf[7:9], uint16(len(cert)))
	binary.BigEndian.PutUint16(buf[9:11], uint16(cipherLen))
	binary.BigEndian.PutUint16(buf[11:13], uint16(len(connID)))
	pos := 13
	copy(buf[pos:], cert)
	pos += len(cert)
	for _, cs := range cipherSpecs {
		buf[pos] = cs[0]
		buf[pos+1] = cs[1]
		buf[pos+2] = cs[2]
		pos += 3
	}
	copy(buf[pos:], connID)
	return buf
}

func tlsWireTestAssertSchemaAndASCII(t *testing.T, raw any) map[string]any {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("result type = %T, want map[string]any", raw)
	}
	boolKeys := []string{
		"accepted", "alert_received", "is_cbc", "is_64bit_block",
		"is_rc4", "is_medium", "is_null_encryption", "is_anonymous",
		"is_export", "renegotiation_info_present",
	}
	intKeys := []string{
		"alert_level", "alert_description", "protocol_code",
		"cipher_suite_id", "compression_method", "dhe_modulus_bits",
	}
	strKeys := []string{"protocol_version", "cipher_suite_name"}

	wantCount := len(boolKeys) + len(intKeys) + len(strKeys)
	if len(m) != wantCount {
		t.Fatalf("result key count = %d, want %d (%v)", len(m), wantCount, m)
	}
	for _, k := range boolKeys {
		if _, ok := m[k].(bool); !ok {
			t.Errorf("key %q has type %T, want bool", k, m[k])
		}
	}
	for _, k := range intKeys {
		if _, ok := m[k].(int64); !ok {
			t.Errorf("key %q has type %T, want int64", k, m[k])
		}
	}
	for _, k := range strKeys {
		s, ok := m[k].(string)
		if !ok {
			t.Errorf("key %q has type %T, want string", k, m[k])
			continue
		}
		if !utf8.ValidString(s) || !tlsWireIsPrintableASCII(s) {
			t.Errorf("key %q is not printable ASCII/UTF-8: %q", k, s)
		}
	}
	return m
}

func tlsWireTestExtractClientHelloOffers(t *testing.T, raw []byte) (helloVer uint16, ciphers []uint16, comps []byte) {
	t.Helper()
	if len(raw) < 9 || raw[0] != tlsWireContentHandshake || raw[5] != tlsWireHandshakeClientHello {
		t.Fatalf("not a TLS ClientHello (len=%d)", len(raw))
	}
	body := raw[9:]
	helloVer = binary.BigEndian.Uint16(body[0:2])
	pos := 2 + 32
	sessLen := int(body[pos])
	pos += 1 + sessLen
	cLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for i := 0; i < cLen; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += cLen
	compLen := int(body[pos])
	pos++
	comps = append([]byte(nil), body[pos:pos+compLen]...)
	return helloVer, ciphers, comps
}

func TestTLSWireValidation(t *testing.T) {
	validTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: "tcp", State: "open"}

	if _, err := TLSWireProbe(nil, validTarget, []any{map[string]any{"profile": "tls_modern"}}); err == nil {
		t.Error("expected error for nil context")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := TLSWireProbe(canceled, validTarget, []any{map[string]any{"profile": "tls_modern"}}); err == nil {
		t.Error("expected error for canceled context")
	}

	badTargets := []sdk.Target{
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: "udp"},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 0, Protocol: "tcp"},
		{Protocol: "tcp", Port: 443},
	}
	for _, bt := range badTargets {
		if _, err := TLSWireProbe(context.Background(), bt, []any{map[string]any{"profile": "tls_modern"}}); err == nil {
			t.Errorf("expected error for invalid target %+v", bt)
		}
	}

	badArgs := [][]any{
		nil,
		{},
		{"tls_modern"},
		{map[string]any{}},
		{map[string]any{"profile": ""}},
		{map[string]any{"profile": 123}},
		{map[string]any{"profile": "not_a_profile"}},
		{map[string]any{"profile": "tls_modern", "sni": 42}},
		{map[string]any{"profile": "tls_modern", "sni": "bad\r\nhost"}},
		{map[string]any{"profile": "tls_modern", "sni": "bad host"}},
		{map[string]any{"profile": "tls_modern", "sni": "bad\x00host"}},
		{map[string]any{"profile": "tls_modern", "sni": "höst.example"}},
		{map[string]any{"profile": "tls_modern", "sni": "-bad.example"}},
		{map[string]any{"profile": "tls_modern"}, "extra"},
	}
	for i, args := range badArgs {
		if _, err := TLSWireProbe(context.Background(), validTarget, args); err == nil {
			t.Errorf("case %d (%#v): expected validation error", i, args)
		}
	}
}

func TestTLSWireAllProfiles(t *testing.T) {
	type tc struct {
		profile        string
		serverVer      uint16
		tls13ExtVer    uint16
		cipher         uint16
		compMethod     byte
		renegInfo      bool
		dheBits        int
		wantProtoVer   string
		wantProtoCode  int64
		wantCipherName string
		wantCBC        bool
		want64Bit      bool
		wantRC4        bool
		wantMedium     bool
		wantNull       bool
		wantAnon       bool
		wantExport     bool
		wantComp       int64
		wantReneg      bool
		wantDHEBits    int64
		verifyClientCh func(t *testing.T, raw []byte)
	}

	cases := []tc{
		{
			profile:        "ssl3",
			serverVer:      0x0300,
			cipher:         0x002f,
			wantProtoVer:   "SSL 3.0",
			wantProtoCode:  0x0300,
			wantCipherName: "TLS_RSA_WITH_AES_128_CBC_SHA",
			wantCBC:        true,
			verifyClientCh: func(t *testing.T, raw []byte) {
				ver, _, _ := tlsWireTestExtractClientHelloOffers(t, raw)
				if ver != 0x0300 {
					t.Errorf("ssl3 ClientHello version = 0x%04x, want 0x0300", ver)
				}
			},
		},
		{
			profile:        "ssl3_cbc",
			serverVer:      0x0300,
			cipher:         0x000a,
			wantProtoVer:   "SSL 3.0",
			wantProtoCode:  0x0300,
			wantCipherName: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
			wantCBC:        true,
			want64Bit:      true,
			wantMedium:     true,
			verifyClientCh: func(t *testing.T, raw []byte) {
				ver, ciphers, _ := tlsWireTestExtractClientHelloOffers(t, raw)
				if ver != 0x0300 {
					t.Errorf("ssl3_cbc ClientHello version = 0x%04x, want 0x0300", ver)
				}
				for _, c := range ciphers {
					if c == 0x00ff {
						continue
					}
					if !tlsWireClassifyTLSCipher(c).isCBC {
						t.Errorf("ssl3_cbc offered non-CBC cipher 0x%04x", c)
					}
				}
			},
		},
		{
			profile:        "tls_64bit_block",
			serverVer:      0x0303,
			cipher:         0x0007,
			renegInfo:      true,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_RSA_WITH_IDEA_CBC_SHA",
			wantCBC:        true,
			want64Bit:      true,
			wantReneg:      true,
		},
		{
			profile:        "tls_rc4",
			serverVer:      0x0303,
			cipher:         0xc011,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
			wantRC4:        true,
		},
		{
			profile:        "tls_medium",
			serverVer:      0x0303,
			cipher:         0xc012,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
			wantCBC:        true,
			want64Bit:      true,
			wantMedium:     true,
		},
		{
			profile:        "tls_null",
			serverVer:      0x0303,
			cipher:         0x003b,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_RSA_WITH_NULL_SHA256",
			wantNull:       true,
		},
		{
			profile:        "tls_anon",
			serverVer:      0x0303,
			cipher:         0x0034,
			dheBits:        1024,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
			wantCBC:        true,
			wantAnon:       true,
			wantDHEBits:    1024,
		},
		{
			profile:        "tls_export",
			serverVer:      0x0301,
			cipher:         0x0003,
			wantProtoVer:   "TLS 1.0",
			wantProtoCode:  0x0301,
			wantCipherName: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
			wantRC4:        true,
			wantExport:     true,
		},
		{
			profile:        "tls_dhe",
			serverVer:      0x0303,
			cipher:         0x009e,
			dheBits:        2048,
			renegInfo:      true,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
			wantReneg:      true,
			wantDHEBits:    2048,
		},
		{
			profile:        "tls_compression",
			serverVer:      0x0303,
			cipher:         0xc02f,
			compMethod:     1,
			wantProtoVer:   "TLS 1.2",
			wantProtoCode:  0x0303,
			wantCipherName: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			wantComp:       1,
			verifyClientCh: func(t *testing.T, raw []byte) {
				_, _, comps := tlsWireTestExtractClientHelloOffers(t, raw)
				if !bytes.Equal(comps, []byte{0x01, 0x00}) {
					t.Errorf("tls_compression offered %v, want [1 0]", comps)
				}
			},
		},
		{
			profile:        "tls_modern",
			serverVer:      0x0303,
			tls13ExtVer:    0x0304,
			cipher:         0x1301,
			wantProtoVer:   "TLS 1.3",
			wantProtoCode:  0x0304,
			wantCipherName: "TLS_AES_128_GCM_SHA256",
		},
		{
			profile:        "tls_legacy",
			serverVer:      0x0302,
			cipher:         0xc013,
			renegInfo:      true,
			wantProtoVer:   "TLS 1.1",
			wantProtoCode:  0x0302,
			wantCipherName: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
			wantCBC:        true,
			wantReneg:      true,
			verifyClientCh: func(t *testing.T, raw []byte) {
				ver, _, _ := tlsWireTestExtractClientHelloOffers(t, raw)
				if ver != 0x0302 {
					t.Errorf("tls_legacy ClientHello version = 0x%04x, want 0x0302", ver)
				}
			},
		},
	}

	for _, c := range cases {
		t.Run(c.profile, func(t *testing.T) {
			capturedCh := make(chan []byte, 1)
			target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
				hello, err := tlsWireTestReadClientHello(conn)
				if err != nil {
					return
				}
				capturedCh <- hello
				sh := tlsWireTestBuildServerHelloMsg(c.serverVer, c.cipher, c.compMethod, c.renegInfo, c.tls13ExtVer)
				var flight []byte
				flight = append(flight, tlsWireTestBuildTLSRecord(tlsWireContentHandshake, c.serverVer, sh)...)
				if c.dheBits > 0 {
					cert := tlsWireTestBuildHandshakeMsg(0x0b, make([]byte, 64))
					flight = append(flight, tlsWireTestBuildTLSRecord(tlsWireContentHandshake, c.serverVer, cert)...)
					dhP := make([]byte, c.dheBits/8)
					dhP[0] = 0x80
					dhP[len(dhP)-1] = 0x01
					ske := tlsWireTestBuildDHEServerKeyExchangeMsg(dhP)
					flight = append(flight, tlsWireTestBuildTLSRecord(tlsWireContentHandshake, c.serverVer, ske)...)
				}
				shd := tlsWireTestBuildHandshakeMsg(tlsWireHandshakeServerHelloDone, nil)
				flight = append(flight, tlsWireTestBuildTLSRecord(tlsWireContentHandshake, c.serverVer, shd)...)
				_, _ = conn.Write(flight)
			})

			raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": c.profile}})
			if err != nil {
				t.Fatalf("TLSWireProbe(%s) error: %v", c.profile, err)
			}
			res := tlsWireTestAssertSchemaAndASCII(t, raw)
			if c.verifyClientCh != nil {
				c.verifyClientCh(t, <-capturedCh)
			}

			if res["accepted"] != true {
				t.Fatalf("accepted = %v, want true", res["accepted"])
			}
			if res["alert_received"] != false {
				t.Errorf("alert_received = %v, want false", res["alert_received"])
			}
			if res["protocol_version"] != c.wantProtoVer || res["protocol_code"] != c.wantProtoCode {
				t.Errorf("protocol = (%q, 0x%x), want (%q, 0x%x)", res["protocol_version"], res["protocol_code"], c.wantProtoVer, c.wantProtoCode)
			}
			if res["cipher_suite_id"] != int64(c.cipher) || res["cipher_suite_name"] != c.wantCipherName {
				t.Errorf("cipher = (0x%x, %q), want (0x%x, %q)", res["cipher_suite_id"], res["cipher_suite_name"], c.cipher, c.wantCipherName)
			}
			if res["is_cbc"] != c.wantCBC ||
				res["is_64bit_block"] != c.want64Bit ||
				res["is_rc4"] != c.wantRC4 ||
				res["is_medium"] != c.wantMedium ||
				res["is_null_encryption"] != c.wantNull ||
				res["is_anonymous"] != c.wantAnon ||
				res["is_export"] != c.wantExport {
				t.Errorf("cipher flags mismatch: %+v", res)
			}
			if res["compression_method"] != c.wantComp {
				t.Errorf("compression_method = %v, want %d", res["compression_method"], c.wantComp)
			}
			if res["renegotiation_info_present"] != c.wantReneg {
				t.Errorf("renegotiation_info_present = %v, want %v", res["renegotiation_info_present"], c.wantReneg)
			}
			if res["dhe_modulus_bits"] != c.wantDHEBits {
				t.Errorf("dhe_modulus_bits = %v, want %d", res["dhe_modulus_bits"], c.wantDHEBits)
			}
		})
	}
}

func TestTLSWireDHEModulusParsingAndFragmentation(t *testing.T) {
	tests := []struct {
		name     string
		dhP      []byte
		fragment bool
		wantBits int64
	}{
		{
			name: "1024-bit exact",
			dhP: func() []byte {
				b := make([]byte, 128)
				b[0] = 0x80
				b[127] = 0x01
				return b
			}(),
			wantBits: 1024,
		},
		{
			name: "1024-bit with leading zero padding",
			dhP: func() []byte {
				b := make([]byte, 129)
				b[0] = 0x00
				b[1] = 0x80
				b[128] = 0x01
				return b
			}(),
			wantBits: 1024,
		},
		{
			name: "2048-bit fragmented across 13-byte records",
			dhP: func() []byte {
				b := make([]byte, 256)
				b[0] = 0xff
				b[255] = 0x01
				return b
			}(),
			fragment: true,
			wantBits: 2048,
		},
		{
			name: "512-bit export DHE",
			dhP: func() []byte {
				b := make([]byte, 64)
				b[0] = 0xc0
				b[63] = 0x01
				return b
			}(),
			wantBits: 512,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
				if _, err := tlsWireTestReadClientHello(conn); err != nil {
					return
				}
				var hsStream []byte
				hsStream = append(hsStream, tlsWireTestBuildServerHelloMsg(0x0303, 0x009e, 0, true, 0)...)
				hsStream = append(hsStream, tlsWireTestBuildHandshakeMsg(0x0b, make([]byte, 120))...)
				hsStream = append(hsStream, tlsWireTestBuildDHEServerKeyExchangeMsg(tc.dhP)...)
				hsStream = append(hsStream, tlsWireTestBuildHandshakeMsg(tlsWireHandshakeServerHelloDone, nil)...)

				if tc.fragment {
					for i := 0; i < len(hsStream); i += 13 {
						end := i + 13
						if end > len(hsStream) {
							end = len(hsStream)
						}
						rec := tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, hsStream[i:end])
						_, _ = conn.Write(rec)
					}
				} else {
					rec := tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, hsStream)
					_, _ = conn.Write(rec)
				}
			})

			raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_dhe"}})
			if err != nil {
				t.Fatalf("TLSWireProbe error: %v", err)
			}
			res := tlsWireTestAssertSchemaAndASCII(t, raw)
			if res["accepted"] != true || res["dhe_modulus_bits"] != tc.wantBits {
				t.Fatalf("accepted=%v dhe_modulus_bits=%v, want true and %d", res["accepted"], res["dhe_modulus_bits"], tc.wantBits)
			}
		})
	}
}

func TestTLSWireCompressionMethodZeroVsOne(t *testing.T) {
	for _, method := range []byte{0, 1} {
		t.Run("comp_"+strconv.Itoa(int(method)), func(t *testing.T) {
			target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
				if _, err := tlsWireTestReadClientHello(conn); err != nil {
					return
				}
				sh := tlsWireTestBuildServerHelloMsg(0x0303, 0xc02f, method, true, 0)
				_, _ = conn.Write(tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, sh))
			})

			raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_compression"}})
			if err != nil {
				t.Fatalf("TLSWireProbe error: %v", err)
			}
			res := tlsWireTestAssertSchemaAndASCII(t, raw)
			if res["accepted"] != true || res["compression_method"] != int64(method) {
				t.Fatalf("accepted=%v compression_method=%v, want true and %d", res["accepted"], res["compression_method"], method)
			}
		})
	}
}

func TestTLSWireAlertRejectionAndWarningAlert(t *testing.T) {
	t.Run("fatal handshake_failure alert", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			if _, err := tlsWireTestReadClientHello(conn); err != nil {
				return
			}
			alert := tlsWireTestBuildTLSRecord(tlsWireContentAlert, 0x0303, []byte{2, 40})
			_, _ = conn.Write(alert)
		})

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_rc4"}})
		if err != nil {
			t.Fatalf("expected alert result without error, got: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false || res["alert_received"] != true || res["alert_level"] != int64(2) || res["alert_description"] != int64(40) {
			t.Fatalf("unexpected alert result: %+v", res)
		}
	})

	t.Run("warning unrecognized_name followed by ServerHello", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			if _, err := tlsWireTestReadClientHello(conn); err != nil {
				return
			}
			warn := tlsWireTestBuildTLSRecord(tlsWireContentAlert, 0x0303, []byte{1, 112})
			sh := tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, tlsWireTestBuildServerHelloMsg(0x0303, 0xc02f, 0, true, 0))
			_, _ = conn.Write(append(warn, sh...))
		})

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_modern", "sni": "unknown.example.test"}})
		if err != nil {
			t.Fatalf("TLSWireProbe error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != true || res["alert_received"] != true || res["alert_level"] != int64(1) || res["alert_description"] != int64(112) {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("immediate EOF rejection", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
			// Close immediately without sending any bytes.
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl3"}})
		if err != nil {
			t.Fatalf("expected clean rejection on EOF, got error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false || res["alert_received"] != false {
			t.Fatalf("unexpected EOF rejection: %+v", res)
		}
	})
}

func TestTLSWireSSL2AcceptedAndRejected(t *testing.T) {
	t.Run("ssl2 accepted", func(t *testing.T) {
		sawHelloCh := make(chan []byte, 1)
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			hello, err := tlsWireTestReadClientHello(conn)
			if err != nil {
				return
			}
			sawHelloCh <- hello
			resp := tlsWireTestBuildSSL2ServerHello(0x0002, []byte{0x30, 0x82, 0x00, 0x01}, [][3]byte{
				{0x07, 0x00, 0xc0}, // SSL2_CK_DES_192_EDE3_CBC_WITH_MD5
				{0x01, 0x00, 0x80}, // SSL2_CK_RC4_128_WITH_MD5
			})
			_, _ = conn.Write(resp)
		})

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("TLSWireProbe(ssl2) error: %v", err)
		}
		sawHello := <-sawHelloCh
		if len(sawHello) < 11 || sawHello[0]&0x80 == 0 || sawHello[2] != 0x01 || binary.BigEndian.Uint16(sawHello[3:5]) != 0x0002 {
			t.Fatalf("unexpected SSLv2 ClientHello prefix: %x", sawHello)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != true ||
			res["protocol_version"] != "SSL 2.0" ||
			res["protocol_code"] != int64(0x0002) ||
			res["cipher_suite_id"] != int64(0x0700c0) ||
			res["cipher_suite_name"] != "SSL2_CK_DES_192_EDE3_CBC_WITH_MD5" ||
			res["is_cbc"] != true ||
			res["is_64bit_block"] != true ||
			res["is_medium"] != true {
			t.Fatalf("unexpected SSLv2 accepted result: %+v", res)
		}
	})

	t.Run("ssl2 rejected wrong version", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
			resp := tlsWireTestBuildSSL2ServerHello(0x0300, []byte{0x01}, [][3]byte{{0x01, 0x00, 0x80}})
			_, _ = conn.Write(resp)
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false {
			t.Fatalf("expected accepted=false for non-0x0002 version, got %+v", res)
		}
	})

	t.Run("ssl2 rejected empty cipher list", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
			resp := tlsWireTestBuildSSL2ServerHello(0x0002, []byte{0x01}, nil)
			_, _ = conn.Write(resp)
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false {
			t.Fatalf("expected accepted=false for empty cipher list, got %+v", res)
		}
	})

	t.Run("ssl2 rejected with SSL2 error message", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
			// 2-byte SSLv2 header (len=3), msg_type=0 (ERROR), error_code=0x0001 (NO_CIPHER)
			_, _ = conn.Write([]byte{0x80, 0x03, 0x00, 0x00, 0x01})
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false || res["alert_received"] != false {
			t.Fatalf("unexpected SSLv2 error rejection: %+v", res)
		}
	})

	t.Run("ssl2 rejected with TLS alert", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
			alert := tlsWireTestBuildTLSRecord(tlsWireContentAlert, 0x0303, []byte{2, 70})
			_, _ = conn.Write(alert)
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false || res["alert_received"] != true || res["alert_description"] != int64(70) {
			t.Fatalf("unexpected SSLv2 TLS alert rejection: %+v", res)
		}
	})

	t.Run("ssl2 rejected via immediate close", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			_, _ = tlsWireTestReadClientHello(conn)
		})
		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != false || res["alert_received"] != false {
			t.Fatalf("unexpected SSLv2 EOF rejection: %+v", res)
		}
	})
}

func TestTLSWireAgainstRealGoTLSServers(t *testing.T) {
	t.Run("TLS 1.3 modern with SNI override keeping dial IP", func(t *testing.T) {
		seenSNICh := make(chan string, 4)
		target := tlsWireTestStartGoTLSServer(t, &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
		}, func(hi *tls.ClientHelloInfo) {
			seenSNICh <- hi.ServerName
		})
		target.Host = "logical-host.invalid"

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{
			"profile": "tls_modern",
			"sni":     "override.example.test",
		}})
		if err != nil {
			t.Fatalf("TLSWireProbe(tls_modern/TLS1.3) error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != true || res["protocol_version"] != "TLS 1.3" || res["protocol_code"] != int64(0x0304) {
			t.Fatalf("unexpected TLS 1.3 result: %+v", res)
		}
		if seenSNI := <-seenSNICh; seenSNI != "override.example.test" {
			t.Errorf("server observed SNI = %q, want %q", seenSNI, "override.example.test")
		}

		// Modern TLS 1.3-only server must reject tls_legacy with an alert.
		legacyRaw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_legacy"}})
		if err != nil {
			t.Fatalf("TLSWireProbe(tls_legacy against TLS 1.3) error: %v", err)
		}
		legacyRes := tlsWireTestAssertSchemaAndASCII(t, legacyRaw)
		if legacyRes["accepted"] != false || legacyRes["alert_received"] != true {
			t.Fatalf("expected alert rejection for tls_legacy on TLS 1.3 server, got: %+v", legacyRes)
		}

		// Modern TLS 1.3-only server must also reject ssl2.
		ssl2Raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "ssl2"}})
		if err != nil {
			t.Fatalf("TLSWireProbe(ssl2 against TLS 1.3) error: %v", err)
		}
		ssl2Res := tlsWireTestAssertSchemaAndASCII(t, ssl2Raw)
		if ssl2Res["accepted"] != false {
			t.Fatalf("expected accepted=false for ssl2 on Go TLS 1.3 server, got: %+v", ssl2Res)
		}
	})

	t.Run("TLS 1.2 AEAD modern and renegotiation_info", func(t *testing.T) {
		target := tlsWireTestStartGoTLSServer(t, &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}, nil)

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_modern"}})
		if err != nil {
			t.Fatalf("TLSWireProbe(tls_modern/TLS1.2) error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != true || res["protocol_version"] != "TLS 1.2" || res["renegotiation_info_present"] != true {
			t.Fatalf("unexpected TLS 1.2 result: %+v", res)
		}
	})

	t.Run("TLS 1.0 legacy accepted", func(t *testing.T) {
		target := tlsWireTestStartGoTLSServer(t, &tls.Config{
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS10,
		}, nil)

		raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_legacy"}})
		if err != nil {
			t.Fatalf("TLSWireProbe(tls_legacy/TLS1.0) error: %v", err)
		}
		res := tlsWireTestAssertSchemaAndASCII(t, raw)
		if res["accepted"] != true || res["protocol_version"] != "TLS 1.0" || res["protocol_code"] != int64(0x0301) || res["is_cbc"] != true {
			t.Fatalf("unexpected TLS 1.0 result: %+v", res)
		}
	})
}

func TestTLSWireNonTLSHTTPServerFailure(t *testing.T) {
	t.Run("immediate HTTP 400 response", func(t *testing.T) {
		target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
			buf := make([]byte, 512)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		})
		for _, profile := range []string{"tls_modern", "ssl2"} {
			if res, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": profile}}); err == nil {
				t.Errorf("profile %s against HTTP 400 server unexpectedly succeeded: %+v", profile, res)
			}
		}
	})

	t.Run("httptest plain HTTP server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("plain http"))
		}))
		defer srv.Close()

		host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("parse port: %v", err)
		}
		target := sdk.Target{Host: host, IP: host, Port: uint16(port), Protocol: "tcp", State: "open"}

		for _, profile := range []string{"tls_modern", "ssl2"} {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			res, err := TLSWireProbe(ctx, target, []any{map[string]any{"profile": profile}})
			cancel()
			if err == nil {
				t.Errorf("profile %s against plain httptest server unexpectedly succeeded: %+v", profile, res)
			}
		}
	})
}

func TestTLSWireReadCapBounded(t *testing.T) {
	target, _ := tlsWireTestStartTCPServer(t, func(conn net.Conn) {
		if _, err := tlsWireTestReadClientHello(conn); err != nil {
			return
		}
		// Send DHE ServerHello followed by >32 KiB of oversized Certificate records.
		sh := tlsWireTestBuildServerHelloMsg(0x0303, 0x009e, 0, true, 0)
		_, _ = conn.Write(tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, sh))
		bigCert := tlsWireTestBuildHandshakeMsg(0x0b, make([]byte, 40000))
		for i := 0; i < len(bigCert); i += 16000 {
			end := i + 16000
			if end > len(bigCert) {
				end = len(bigCert)
			}
			_, _ = conn.Write(tlsWireTestBuildTLSRecord(tlsWireContentHandshake, 0x0303, bigCert[i:end]))
		}
	})

	raw, err := TLSWireProbe(context.Background(), target, []any{map[string]any{"profile": "tls_dhe"}})
	if err != nil {
		t.Fatalf("expected graceful bounded return after ServerHello, got error: %v", err)
	}
	res := tlsWireTestAssertSchemaAndASCII(t, raw)
	if res["accepted"] != true || res["dhe_modulus_bits"] != int64(0) {
		t.Fatalf("unexpected bounded result: %+v", res)
	}
}
