package scribe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func netLegacyTestStartTCP(t *testing.T, handler func(net.Conn)) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				handler(c)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func netLegacyTestStartUDP(t *testing.T, handler func(req []byte) []byte) (string, uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 8192)
		for {
			n, remote, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			if resp := handler(req); resp != nil {
				_, _ = pc.WriteTo(resp, remote)
			}
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func netLegacyTestAssertCleanResult(t *testing.T, res map[string]any, forbidden ...string) {
	t.Helper()
	serialized := fmt.Sprintf("%#v", res)
	for _, secret := range forbidden {
		if strings.Contains(serialized, secret) {
			t.Fatalf("result leaked forbidden value %q: %s", secret, serialized)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if !utf8.ValidString(x) {
				t.Fatalf("result contains invalid UTF-8 string: %x", x)
			}
		case []byte:
			t.Fatalf("result contains raw []byte: %x", x)
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		case map[string]any:
			for k, val := range x {
				if !utf8.ValidString(k) {
					t.Fatalf("result contains invalid UTF-8 key: %x", k)
				}
				walk(val)
			}
		}
	}
	walk(res)
}

func netLegacyTestAsMap(t *testing.T) func(any, error) map[string]any {
	t.Helper()
	return func(v any, err error) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("expected map[string]any, got %T", v)
		}
		return m
	}
}

func TestNetLegacyProbeValidation(t *testing.T) {
	tcpTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 23, Protocol: "tcp", State: "open"}
	udpTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 177, Protocol: "udp", State: "open"}
	tlsTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 23, Protocol: "tcp", TLS: true, State: "open"}

	cases := []struct {
		name   string
		target sdk.Target
		args   []any
	}{
		{"missing args", tcpTarget, nil},
		{"non-map opts", tcpTarget, []any{"telnet"}},
		{"missing protocol", tcpTarget, []any{map[string]any{}}},
		{"unknown protocol", tcpTarget, []any{map[string]any{"protocol": "gopher"}}},
		{"telnet on udp", udpTarget, []any{map[string]any{"protocol": "telnet"}}},
		{"telnet on tls", tlsTarget, []any{map[string]any{"protocol": "telnet"}}},
		{"rexec on udp", udpTarget, []any{map[string]any{"protocol": "rexec"}}},
		{"xdmcp on tcp", tcpTarget, []any{map[string]any{"protocol": "xdmcp"}}},
		{"ntp_mode6 on tcp", tcpTarget, []any{map[string]any{"protocol": "ntp_mode6"}}},
		{"mdns_unicast on tcp", tcpTarget, []any{map[string]any{"protocol": "mdns_unicast"}}},
		{"nfs_export bad vers", tcpTarget, []any{map[string]any{"protocol": "nfs_export", "vers": int64(2)}}},
		{"ipp_get_jobs on udp", udpTarget, []any{map[string]any{"protocol": "ipp_get_jobs"}}},
		{"ipp_get_jobs bad path", tcpTarget, []any{map[string]any{"protocol": "ipp_get_jobs", "path": "http://evil.invalid/"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NetLegacyProbe(context.Background(), tc.target, tc.args); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestNetLegacyProbeTelnet(t *testing.T) {
	cases := []struct {
		name           string
		payload        []byte
		wantRecognized bool
		wantIACCount   int64
	}{
		{
			name:           "iac triplets with ascii banner",
			payload:        []byte("\xff\xfd\x18\xff\xfd\x20\xff\xfb\x01Welcome to LegacyTelnet\r\nlogin: "),
			wantRecognized: true,
			wantIACCount:   3,
		},
		{
			name:           "iac triplets only",
			payload:        []byte{0xff, 0xfd, 0x18, 0xff, 0xfc, 0x03},
			wantRecognized: true,
			wantIACCount:   2,
		},
		{
			name:           "random binary 0xff noise",
			payload:        []byte{0x00, 0x81, 0xff, 0xfd, 0x01, 0xff, 0x02, 0xde, 0xad},
			wantRecognized: false,
			wantIACCount:   0,
		},
		{
			name:           "http response rejected",
			payload:        []byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n\xff\xfd\x01"),
			wantRecognized: false,
			wantIACCount:   0,
		},
		{
			name:           "tls record rejected",
			payload:        []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0xff, 0xfd, 0x01, 0x00, 0x00},
			wantRecognized: false,
			wantIACCount:   0,
		},
		{
			name:           "plain ascii without iac",
			payload:        []byte("220 mail.example.test ESMTP\r\n"),
			wantRecognized: false,
			wantIACCount:   0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
				_, _ = c.Write(tc.payload)
			})
			target := sdk.Target{Host: "telnet.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
			got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "telnet"}}))
			netLegacyTestAssertCleanResult(t, got, "Welcome", "LegacyTelnet", "login")
			want := map[string]any{
				"complete":   true,
				"recognized": tc.wantRecognized,
				"iac_count":  tc.wantIACCount,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}
}

func TestNetLegacyProbeRexec(t *testing.T) {
	t.Run("recognized bsd rexecd error byte without text retention", func(t *testing.T) {
		probeCh := make(chan []byte, 1)
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			buf := make([]byte, 5)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			probeCh <- append([]byte(nil), buf...)
			_, _ = c.Write([]byte("\x01Login incorrect: secret-hostname-leak\n"))
		})
		target := sdk.Target{Host: "rexec.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "rexec"}}))
		netLegacyTestAssertCleanResult(t, got, "Login incorrect", "secret-hostname-leak")

		seenProbe := <-probeCh
		if !bytes.Equal(seenProbe, []byte("0\x00\x00\x00\x00")) {
			t.Fatalf("probe bytes = %x, want 3000000000", seenProbe)
		}
		want := map[string]any{
			"complete":   true,
			"recognized": true,
			"error_byte": int64(1),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("non-rexec binary rejected", func(t *testing.T) {
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			buf := make([]byte, 5)
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write([]byte{0x01, 0xff, 0xfe, 0x00, 0x80})
		})
		target := sdk.Target{Host: "rexec.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "rexec"}}))
		if got["recognized"] != false || got["complete"] != true || got["error_byte"] != int64(1) {
			t.Fatalf("unexpected result: %#v", got)
		}
	})
}

func TestNetLegacyProbeXDMCP(t *testing.T) {
	buildXDMCP := func(version, opcode uint16, body []byte) []byte {
		out := make([]byte, 6+len(body))
		binary.BigEndian.PutUint16(out[0:2], version)
		binary.BigEndian.PutUint16(out[2:4], opcode)
		binary.BigEndian.PutUint16(out[4:6], uint16(len(body)))
		copy(out[6:], body)
		return out
	}
	appendArray8 := func(dst []byte, s string) []byte {
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
		return append(dst, s...)
	}

	var willingBody []byte
	willingBody = appendArray8(willingBody, "")
	willingBody = appendArray8(willingBody, "private-workstation.corp")
	willingBody = appendArray8(willingBody, "Willing to manage")

	var unwillingBody []byte
	unwillingBody = appendArray8(unwillingBody, "private-workstation.corp")
	unwillingBody = appendArray8(unwillingBody, "Too many sessions")

	cases := []struct {
		name           string
		reply          []byte
		wantRecognized bool
		wantOpcode     int64
		wantWilling    bool
	}{
		{"willing", buildXDMCP(1, 3, willingBody), true, 3, true},
		{"unwilling", buildXDMCP(1, 4, unwillingBody), true, 4, false},
		{"wrong version", buildXDMCP(2, 3, willingBody), false, 3, false},
		{"length mismatch", append(buildXDMCP(1, 3, willingBody), 0x00), false, 3, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqCh := make(chan []byte, 1)
			ip, port := netLegacyTestStartUDP(t, func(req []byte) []byte {
				reqCh <- append([]byte(nil), req...)
				return tc.reply
			})
			target := sdk.Target{Host: "xdmcp.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
			got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "xdmcp"}}))
			netLegacyTestAssertCleanResult(t, got, "private-workstation.corp", "Willing to manage")

			sawReq := <-reqCh
			if !bytes.Equal(sawReq, []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00}) {
				t.Fatalf("xdmcp query = %x", sawReq)
			}
			want := map[string]any{
				"complete":   true,
				"recognized": tc.wantRecognized,
				"opcode":     tc.wantOpcode,
				"willing":    tc.wantWilling,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}
}

func TestNetLegacyProbeNTPMode6(t *testing.T) {
	buildNTP6 := func(b0, b1 byte, seq, status uint16, payload string) []byte {
		out := make([]byte, 12+len(payload))
		out[0] = b0
		out[1] = b1
		binary.BigEndian.PutUint16(out[2:4], seq)
		binary.BigEndian.PutUint16(out[4:6], status)
		binary.BigEndian.PutUint16(out[10:12], uint16(len(payload)))
		copy(out[12:], payload)
		return out
	}

	cases := []struct {
		name           string
		reply          []byte
		wantRecognized bool
		wantIsError    bool
		wantStatus     int64
	}{
		{
			name:           "valid readvar response strips variable data",
			reply:          buildNTP6(0x16, 0x82, 1, 0x0615, `version="ntpd 4.2.8p15",system="Linux/internal-host"`),
			wantRecognized: true,
			wantIsError:    false,
			wantStatus:     0x0615,
		},
		{
			name:           "valid error bit set",
			reply:          buildNTP6(0x16, 0xc2, 1, 0x0004, ""),
			wantRecognized: true,
			wantIsError:    true,
			wantStatus:     0x0004,
		},
		{
			name:           "wrong sequence id rejected",
			reply:          buildNTP6(0x16, 0x82, 2, 0x0615, ""),
			wantRecognized: false,
			wantIsError:    false,
			wantStatus:     0x0615,
		},
		{
			name:           "missing response bit rejected",
			reply:          buildNTP6(0x16, 0x02, 1, 0x0000, ""),
			wantRecognized: false,
			wantIsError:    false,
			wantStatus:     0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqCh := make(chan []byte, 1)
			ip, port := netLegacyTestStartUDP(t, func(req []byte) []byte {
				reqCh <- append([]byte(nil), req...)
				return tc.reply
			})
			target := sdk.Target{Host: "ntp.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
			got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "ntp_mode6"}}))
			netLegacyTestAssertCleanResult(t, got, "ntpd", "internal-host", "Linux")

			sawReq := <-reqCh
			wantReq := []byte{0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}
			if !bytes.Equal(sawReq, wantReq) {
				t.Fatalf("ntp request = %x, want %x", sawReq, wantReq)
			}
			want := map[string]any{
				"complete":    true,
				"recognized":  tc.wantRecognized,
				"mode":        int64(6),
				"opcode":      int64(2),
				"is_error":    tc.wantIsError,
				"status_word": tc.wantStatus,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}
}

func TestNetLegacyProbeMDNSUnicast(t *testing.T) {
	t.Run("recognized mdns ptr answers without leaking hostnames", func(t *testing.T) {
		type mdnsObserved struct {
			rd    bool
			qname string
		}
		obsCh := make(chan mdnsObserved, 1)
		ip, port := netLegacyTestStartUDP(t, func(raw []byte) []byte {
			var req dnsmessage.Message
			if err := req.Unpack(raw); err != nil {
				return nil
			}
			obs := mdnsObserved{rd: req.Header.RecursionDesired}
			if len(req.Questions) == 1 {
				obs.qname = req.Questions[0].Name.String()
			}
			obsCh <- obs
			ptr1, _ := dnsmessage.NewName("_http._tcp.local.")
			ptr2, _ := dnsmessage.NewName("secret-printer._ipp._tcp.local.")
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: true,
					RCode:         dnsmessage.RCodeSuccess,
				},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  req.Questions[0].Name,
							Type:  dnsmessage.TypePTR,
							Class: dnsmessage.ClassINET,
							TTL:   120,
						},
						Body: &dnsmessage.PTRResource{PTR: ptr1},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  req.Questions[0].Name,
							Type:  dnsmessage.TypePTR,
							Class: dnsmessage.ClassINET,
							TTL:   120,
						},
						Body: &dnsmessage.PTRResource{PTR: ptr2},
					},
				},
			}
			wire, _ := resp.Pack()
			return wire
		})

		target := sdk.Target{Host: "mdns.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "mdns_unicast"}}))
		netLegacyTestAssertCleanResult(t, got, "secret-printer", "_http._tcp.local")

		obs := <-obsCh
		if obs.rd {
			t.Fatal("expected RD=0 on mDNS query")
		}
		if obs.qname != "_services._dns-sd._udp.local." {
			t.Fatalf("qname = %q", obs.qname)
		}
		want := map[string]any{
			"complete":      true,
			"recognized":    true,
			"rcode":         "NOERROR",
			"authoritative": true,
			"answer_count":  int64(2),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("txid mismatch rejected", func(t *testing.T) {
		ip, port := netLegacyTestStartUDP(t, func(raw []byte) []byte {
			var req dnsmessage.Message
			if err := req.Unpack(raw); err != nil {
				return nil
			}
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:       req.Header.ID ^ 0xffff,
					Response: true,
					RCode:    dnsmessage.RCodeSuccess,
				},
				Questions: req.Questions,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: "mdns.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "mdns_unicast"}}))
		if got["complete"] != true || got["recognized"] != false {
			t.Fatalf("expected unrecognized reply on txid mismatch, got %#v", got)
		}
	})
}

func netLegacyTestAppendXDRString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	dst = append(dst, s...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

type netLegacyTestNFSExport struct {
	dir    string
	groups []string
}

func netLegacyTestBuildNFSMountExportReply(xid, acceptStat uint32, exports []netLegacyTestNFSExport) []byte {
	var out []byte
	out = binary.BigEndian.AppendUint32(out, xid)
	out = binary.BigEndian.AppendUint32(out, 1) // REPLY
	out = binary.BigEndian.AppendUint32(out, 0) // MSG_ACCEPTED
	out = binary.BigEndian.AppendUint32(out, 0) // AUTH_NULL verf flavor
	out = binary.BigEndian.AppendUint32(out, 0) // AUTH_NULL verf len
	out = binary.BigEndian.AppendUint32(out, acceptStat)
	if acceptStat != 0 {
		return out
	}
	for _, exp := range exports {
		out = binary.BigEndian.AppendUint32(out, 1) // hasNode
		out = netLegacyTestAppendXDRString(out, exp.dir)
		for _, g := range exp.groups {
			out = binary.BigEndian.AppendUint32(out, 1) // hasGroup
			out = netLegacyTestAppendXDRString(out, g)
		}
		out = binary.BigEndian.AppendUint32(out, 0) // end groups
	}
	out = binary.BigEndian.AppendUint32(out, 0) // end exports
	return out
}

func TestNetLegacyProbeNFSExport(t *testing.T) {
	t.Run("tcp restricted exports multi-fragment", func(t *testing.T) {
		type rpcMeta struct{ prog, vers, proc uint32 }
		metaCh := make(chan rpcMeta, 1)
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			marker := binary.BigEndian.Uint32(hdr[:])
			callLen := int(marker & 0x7fffffff)
			call := make([]byte, callLen)
			if _, err := io.ReadFull(c, call); err != nil {
				return
			}
			xid := binary.BigEndian.Uint32(call[0:4])
			metaCh <- rpcMeta{
				prog: binary.BigEndian.Uint32(call[12:16]),
				vers: binary.BigEndian.Uint32(call[16:20]),
				proc: binary.BigEndian.Uint32(call[20:24]),
			}

			reply := netLegacyTestBuildNFSMountExportReply(xid, 0, []netLegacyTestNFSExport{
				{dir: "/srv/private-finance", groups: []string{"10.10.0.0/24", "backup01.corp"}},
				{dir: "/var/db-snapshots", groups: []string{"192.168.100.5"}},
			})
			// Split into two RFC 5531 TCP fragments to test multi-fragment reassembly.
			split := len(reply) / 2
			frag1 := make([]byte, 4+split)
			binary.BigEndian.PutUint32(frag1[0:4], uint32(split)) // non-last
			copy(frag1[4:], reply[:split])
			frag2 := make([]byte, 4+len(reply)-split)
			binary.BigEndian.PutUint32(frag2[0:4], 0x80000000|uint32(len(reply)-split)) // last
			copy(frag2[4:], reply[split:])
			_, _ = c.Write(frag1)
			_, _ = c.Write(frag2)
		})

		target := sdk.Target{Host: "nfs.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "nfs_export"}}))
		netLegacyTestAssertCleanResult(t, got, "private-finance", "backup01.corp", "db-snapshots")

		meta := <-metaCh
		if meta.prog != 100005 || meta.vers != 3 || meta.proc != 5 {
			t.Fatalf("RPC call = prog:%d vers:%d proc:%d", meta.prog, meta.vers, meta.proc)
		}
		want := map[string]any{
			"complete":           true,
			"recognized":         true,
			"mount_version":      int64(3),
			"export_count":       int64(2),
			"world_export_count": int64(0),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("tcp world-exported entries all wildcard forms", func(t *testing.T) {
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			call := make([]byte, int(binary.BigEndian.Uint32(hdr[:])&0x7fffffff))
			if _, err := io.ReadFull(c, call); err != nil {
				return
			}
			xid := binary.BigEndian.Uint32(call[0:4])
			reply := netLegacyTestBuildNFSMountExportReply(xid, 0, []netLegacyTestNFSExport{
				{dir: "/export/open-nil", groups: nil},
				{dir: "/export/open-star", groups: []string{"*"}},
				{dir: "/export/open-everyone", groups: []string{"10.0.0.1", "Everyone"}},
				{dir: "/export/open-v4", groups: []string{"0.0.0.0/0"}},
				{dir: "/export/open-v6", groups: []string{"::/0"}},
				{dir: "/export/restricted", groups: []string{"10.0.0.2"}},
			})
			frame := make([]byte, 4+len(reply))
			binary.BigEndian.PutUint32(frame[0:4], 0x80000000|uint32(len(reply)))
			copy(frame[4:], reply)
			_, _ = c.Write(frame)
		})

		target := sdk.Target{Host: "nfs.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "nfs_export"}}))
		netLegacyTestAssertCleanResult(t, got, "/export/open", "Everyone")
		want := map[string]any{
			"complete":           true,
			"recognized":         true,
			"mount_version":      int64(3),
			"export_count":       int64(6),
			"world_export_count": int64(5),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("udp mount v1 world and restricted", func(t *testing.T) {
		versCh := make(chan uint32, 1)
		ip, port := netLegacyTestStartUDP(t, func(call []byte) []byte {
			if len(call) < 40 {
				return nil
			}
			xid := binary.BigEndian.Uint32(call[0:4])
			versCh <- binary.BigEndian.Uint32(call[16:20])
			return netLegacyTestBuildNFSMountExportReply(xid, 0, []netLegacyTestNFSExport{
				{dir: "/home/secret-users", groups: nil},
				{dir: "/opt/internal", groups: []string{"10.2.3.4"}},
			})
		})
		target := sdk.Target{Host: "nfs.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{
			map[string]any{"protocol": "nfs_export", "vers": int64(1)},
		}))
		netLegacyTestAssertCleanResult(t, got, "secret-users", "/opt/internal")
		if sawVers := <-versCh; sawVers != 1 {
			t.Fatalf("mount vers = %d, want 1", sawVers)
		}
		want := map[string]any{
			"complete":           true,
			"recognized":         true,
			"mount_version":      int64(1),
			"export_count":       int64(2),
			"world_export_count": int64(1),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("udp empty export list recognized", func(t *testing.T) {
		ip, port := netLegacyTestStartUDP(t, func(call []byte) []byte {
			xid := binary.BigEndian.Uint32(call[0:4])
			return netLegacyTestBuildNFSMountExportReply(xid, 0, nil)
		})
		target := sdk.Target{Host: "nfs.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "nfs_export"}}))
		want := map[string]any{
			"complete":           true,
			"recognized":         true,
			"mount_version":      int64(3),
			"export_count":       int64(0),
			"world_export_count": int64(0),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("udp accept_stat error rejected", func(t *testing.T) {
		ip, port := netLegacyTestStartUDP(t, func(call []byte) []byte {
			xid := binary.BigEndian.Uint32(call[0:4])
			return netLegacyTestBuildNFSMountExportReply(xid, 2, nil) // PROG_MISMATCH
		})
		target := sdk.Target{Host: "nfs.test", IP: ip, Port: port, Protocol: "udp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "nfs_export"}}))
		if got["complete"] != true || got["recognized"] != false {
			t.Fatalf("expected unrecognized on accept_stat!=0, got %#v", got)
		}
	})
}

func netLegacyTestBuildIPPJobsResponse(status uint16, jobs [][]struct {
	tag   byte
	name  string
	value string
}) []byte {
	var out []byte
	out = append(out, 0x01, 0x01)
	out = binary.BigEndian.AppendUint16(out, status)
	out = binary.BigEndian.AppendUint32(out, 1) // request-id
	out = append(out, 0x01)                     // operation-attributes-tag
	out = netLegacyAppendIPPAttr(out, 0x47, "attributes-charset", "utf-8")
	out = netLegacyAppendIPPAttr(out, 0x48, "attributes-natural-language", "en")
	for _, job := range jobs {
		out = append(out, 0x02) // job-attributes-tag
		for _, attr := range job {
			out = netLegacyAppendIPPAttr(out, attr.tag, attr.name, attr.value)
		}
	}
	out = append(out, 0x03) // end-of-attributes-tag
	return out
}

func TestNetLegacyProbeIPPGetJobs(t *testing.T) {
	ippPayload := netLegacyTestBuildIPPJobsResponse(0x0000, [][]struct {
		tag   byte
		name  string
		value string
	}{
		{
			{tag: 0x21, name: "job-id", value: "\x00\x00\x00\x01"},
			{tag: 0x42, name: "job-name", value: "CONFIDENTIAL-PAYROLL-2026.pdf"},
			{tag: 0x42, name: "job-originating-user-name", value: "alice.secret"},
			{tag: 0x23, name: "job-state", value: "\x00\x00\x00\x05"},
		},
		{
			{tag: 0x21, name: "job-id", value: "\x00\x00\x00\x02"},
			{tag: 0x42, name: "job-name", value: "BOARD-MINUTES.docx"},
			{tag: 0x42, name: "", value: "extra-multi-value-secret"},
			{tag: 0x45, name: "job-uri", value: "ipp://internal-printer.corp/jobs/2"},
		},
	})

	runServerTest := func(t *testing.T, useTLS bool) {
		type ippObserved struct {
			contentType string
			path        string
			body        []byte
		}
		obsCh := make(chan ippObserved, 1)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			obsCh <- ippObserved{
				contentType: r.Header.Get("Content-Type"),
				path:        r.URL.Path,
				body:        body,
			}
			w.Header().Set("Content-Type", "application/ipp")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(ippPayload)
		})
		var srv *httptest.Server
		if useTLS {
			srv = httptest.NewTLSServer(handler)
		} else {
			srv = httptest.NewServer(handler)
		}
		defer srv.Close()

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		host, portStr, err := net.SplitHostPort(parsed.Host)
		if err != nil {
			t.Fatal(err)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}

		target := sdk.Target{Host: "printer.test", IP: host, Port: uint16(portNum), Protocol: "tcp", TLS: useTLS, State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{
			map[string]any{"protocol": "ipp_get_jobs", "path": "/printers/laser"},
		}))
		netLegacyTestAssertCleanResult(t, got,
			"CONFIDENTIAL-PAYROLL", "alice.secret", "BOARD-MINUTES", "internal-printer.corp", "extra-multi-value-secret")

		obs := <-obsCh
		if obs.contentType != "application/ipp" || obs.path != "/printers/laser" {
			t.Fatalf("unexpected HTTP request: content-type=%q path=%q", obs.contentType, obs.path)
		}
		if len(obs.body) < 9 || !bytes.Equal(obs.body[:8], []byte{0x01, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01}) {
			t.Fatalf("unexpected IPP Get-Jobs header: %x", obs.body)
		}
		if !bytes.Contains(obs.body, []byte("ipp://printer.test:")) || obs.body[len(obs.body)-1] != 0x03 {
			t.Fatalf("unexpected IPP Get-Jobs body: %q", obs.body)
		}

		want := map[string]any{
			"complete":    true,
			"recognized":  true,
			"status_code": int64(0),
			"job_count":   int64(2),
			"exposed_categories": []any{
				"job-id",
				"job-name",
				"job-originating-user-name",
				"job-state",
				"job-uri",
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	}

	t.Run("http ipp get-jobs", func(t *testing.T) { runServerTest(t, false) })
	t.Run("https ipps get-jobs", func(t *testing.T) { runServerTest(t, true) })

	t.Run("non-ipp html page rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Not IPP</body></html>"))
		}))
		defer srv.Close()
		parsed, _ := url.Parse(srv.URL)
		host, portStr, _ := net.SplitHostPort(parsed.Host)
		portNum, _ := strconv.Atoi(portStr)
		target := sdk.Target{Host: host, IP: host, Port: uint16(portNum), Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(NetLegacyProbe(context.Background(), target, []any{map[string]any{"protocol": "ipp_get_jobs"}}))
		if got["complete"] != true || got["recognized"] != false {
			t.Fatalf("expected unrecognized on HTML body, got %#v", got)
		}
	})
}

func ldapAnonTestBuildEntry(dn string, attrs []struct {
	name string
	vals []string
}) []byte {
	var attrSeqBody []byte
	for _, a := range attrs {
		var valsBody []byte
		for _, v := range a.vals {
			valsBody = append(valsBody, ldapAnonEncodeTLV(0x04, []byte(v))...)
		}
		var paBody []byte
		paBody = append(paBody, ldapAnonEncodeTLV(0x04, []byte(a.name))...)
		paBody = append(paBody, ldapAnonEncodeTLV(0x31, valsBody)...)
		attrSeqBody = append(attrSeqBody, ldapAnonEncodeTLV(0x30, paBody)...)
	}
	var entryBody []byte
	entryBody = append(entryBody, ldapAnonEncodeTLV(0x04, []byte(dn))...)
	entryBody = append(entryBody, ldapAnonEncodeTLV(0x30, attrSeqBody)...)
	var msgBody []byte
	msgBody = append(msgBody, 0x02, 0x01, 0x01) // messageID = 1
	msgBody = append(msgBody, ldapAnonEncodeTLV(0x64, entryBody)...)
	return ldapAnonEncodeTLV(0x30, msgBody)
}

func ldapAnonTestBuildDone(code byte, matchedDN, diag string) []byte {
	var doneBody []byte
	doneBody = append(doneBody, 0x0a, 0x01, code)
	doneBody = append(doneBody, ldapAnonEncodeTLV(0x04, []byte(matchedDN))...)
	doneBody = append(doneBody, ldapAnonEncodeTLV(0x04, []byte(diag))...)
	var msgBody []byte
	msgBody = append(msgBody, 0x02, 0x01, 0x01) // messageID = 1
	msgBody = append(msgBody, ldapAnonEncodeTLV(0x65, doneBody)...)
	return ldapAnonEncodeTLV(0x30, msgBody)
}

func TestLDAPAnonSearchValidation(t *testing.T) {
	validTarget := sdk.Target{Host: "ldap.test", IP: "127.0.0.1", Port: 389, Protocol: "tcp", State: "open"}
	tlsTarget := sdk.Target{Host: "ldap.test", IP: "127.0.0.1", Port: 636, Protocol: "tcp", TLS: true, State: "open"}
	noIPTarget := sdk.Target{Host: "ldap.test", Port: 389, Protocol: "tcp", State: "open"}

	cases := []struct {
		name   string
		target sdk.Target
		args   []any
	}{
		{"tls rejected", tlsTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "cn"}}},
		{"missing ip rejected", noIPTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "cn"}}},
		{"empty rootdse base_dn rejected", validTarget, []any{map[string]any{"base_dn": "", "attribute": "cn"}}},
		{"blank base_dn rejected", validTarget, []any{map[string]any{"base_dn": "   ", "attribute": "cn"}}},
		{"oversized base_dn rejected", validTarget, []any{map[string]any{"base_dn": strings.Repeat("a", 257), "attribute": "cn"}}},
		{"non-ascii base_dn rejected", validTarget, []any{map[string]any{"base_dn": "dc=ex\x00mple", "attribute": "cn"}}},
		{"rootdse supportedSASLMechanisms rejected", validTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "supportedSASLMechanisms"}}},
		{"rootdse supportedSASLMechanisms mixed case rejected", validTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "SUPPORTEDSASLMECHANISMS"}}},
		{"rootdse namingContexts rejected", validTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "namingContexts"}}},
		{"invalid attr chars rejected", validTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": "cn;binary"}}},
		{"oversized attr rejected", validTarget, []any{map[string]any{"base_dn": "dc=example,dc=test", "attribute": strings.Repeat("a", 65)}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LDAPAnonSearch(context.Background(), tc.target, tc.args); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestLDAPAnonSearchLoopback(t *testing.T) {
	t.Run("anonymous hit matches attribute case-insensitively and retains no values", func(t *testing.T) {
		reqCh := make(chan []byte, 1)
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			r := &io.LimitedReader{R: c, N: 4096}
			tag, env, err := readLDAPValue(r)
			if err != nil || tag != 0x30 {
				return
			}
			reqCh <- env
			entry := ldapAnonTestBuildEntry("dc=corp,dc=example,dc=test", []struct {
				name string
				vals []string
			}{
				// Even if a non-compliant server ignores typesOnly and returns secret values,
				// LDAPAnonSearch must never retain them.
				{name: "OBJECTclass", vals: []string{"top", "secret-org-unit"}},
				{name: "description", vals: []string{"confidential-directory-info"}},
			})
			done := ldapAnonTestBuildDone(0, "", "")
			_, _ = c.Write(entry)
			_, _ = c.Write(done)
		})

		target := sdk.Target{Host: "ldap.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(LDAPAnonSearch(context.Background(), target, []any{
			map[string]any{"base_dn": "dc=corp,dc=example,dc=test", "attribute": "objectClass"},
		}))
		netLegacyTestAssertCleanResult(t, got, "secret-org-unit", "confidential-directory-info", "dc=corp")

		// Verify wire request parameters: messageID=1, SearchRequest(0x63), baseObject, scope=0, deref=0, sizeLimit=1, timeLimit=2, typesOnly=true.
		msg := ldapFields(<-reqCh)
		if id := msg.take(0x02); !bytes.Equal(id, []byte{1}) {
			t.Fatalf("unexpected messageID: %x", id)
		}
		req := ldapFields(msg.take(0x63))
		if base := string(req.take(0x04)); base != "dc=corp,dc=example,dc=test" {
			t.Fatalf("baseObject = %q", base)
		}
		if scope := req.take(0x0a); !bytes.Equal(scope, []byte{0}) {
			t.Fatalf("scope = %x", scope)
		}
		if deref := req.take(0x0a); !bytes.Equal(deref, []byte{0}) {
			t.Fatalf("deref = %x", deref)
		}
		if sizeLimit := req.take(0x02); !bytes.Equal(sizeLimit, []byte{1}) {
			t.Fatalf("sizeLimit = %x", sizeLimit)
		}
		if timeLimit := req.take(0x02); !bytes.Equal(timeLimit, []byte{2}) {
			t.Fatalf("timeLimit = %x", timeLimit)
		}
		if typesOnly := req.take(0x01); len(typesOnly) != 1 || typesOnly[0] == 0 {
			t.Fatalf("expected typesOnly=true, got %x", typesOnly)
		}
		if filter := string(req.take(0x87)); filter != "objectClass" {
			t.Fatalf("present filter = %q", filter)
		}
		attrs := ldapFields(req.take(0x30))
		if attr := string(attrs.take(0x04)); attr != "objectClass" || len(attrs) != 0 || len(req) != 0 {
			t.Fatalf("unexpected requested attributes: %q rem=%d", attr, len(req))
		}

		want := map[string]any{
			"complete":          true,
			"result_code":       int64(0),
			"matched_entry":     true,
			"attribute_present": true,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("matched entry without requested attribute", func(t *testing.T) {
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			r := &io.LimitedReader{R: c, N: 4096}
			_, _, _ = readLDAPValue(r)
			entry := ldapAnonTestBuildEntry("ou=people,dc=example,dc=test", []struct {
				name string
				vals []string
			}{
				{name: "ou", vals: nil},
			})
			done := ldapAnonTestBuildDone(0, "", "")
			_, _ = c.Write(entry)
			_, _ = c.Write(done)
		})
		target := sdk.Target{Host: "ldap.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(LDAPAnonSearch(context.Background(), target, []any{
			map[string]any{"base_dn": "ou=people,dc=example,dc=test", "attribute": "mail"},
		}))
		want := map[string]any{
			"complete":          true,
			"result_code":       int64(0),
			"matched_entry":     true,
			"attribute_present": false,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("insufficientAccessRights 50", func(t *testing.T) {
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			r := &io.LimitedReader{R: c, N: 4096}
			_, _, _ = readLDAPValue(r)
			_, _ = c.Write(ldapAnonTestBuildDone(50, "", "Anonymous bind disallowed"))
		})
		target := sdk.Target{Host: "ldap.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(LDAPAnonSearch(context.Background(), target, []any{
			map[string]any{"base_dn": "dc=example,dc=test", "attribute": "cn"},
		}))
		netLegacyTestAssertCleanResult(t, got, "Anonymous bind disallowed")
		want := map[string]any{
			"complete":          true,
			"result_code":       int64(50),
			"matched_entry":     false,
			"attribute_present": false,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("noSuchObject 32 with long base_dn ber encoding", func(t *testing.T) {
		longDN := "ou=" + strings.Repeat("x", 140) + ",dc=example,dc=test"
		dnCh := make(chan string, 1)
		ip, port := netLegacyTestStartTCP(t, func(c net.Conn) {
			r := &io.LimitedReader{R: c, N: 4096}
			_, env, err := readLDAPValue(r)
			if err != nil {
				return
			}
			msg := ldapFields(env)
			_ = msg.take(0x02)
			req := ldapFields(msg.take(0x63))
			dnCh <- string(req.take(0x04))
			_, _ = c.Write(ldapAnonTestBuildDone(32, "dc=example,dc=test", "No such object"))
		})
		target := sdk.Target{Host: "ldap.test", IP: ip, Port: port, Protocol: "tcp", State: "open"}
		got := netLegacyTestAsMap(t)(LDAPAnonSearch(context.Background(), target, []any{
			map[string]any{"base_dn": longDN, "attribute": "cn"},
		}))
		if sawBaseDN := <-dnCh; sawBaseDN != longDN {
			t.Fatalf("long base_dn roundtrip failed: got len %d, want %d", len(sawBaseDN), len(longDN))
		}
		want := map[string]any{
			"complete":          true,
			"result_code":       int64(32),
			"matched_entry":     false,
			"attribute_present": false,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})
}
