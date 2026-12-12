package scribe

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func smb1TestStartServer(t *testing.T, handler func(net.Conn)) sdk.Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		handler(conn)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return sdk.Target{
		Host:     host,
		IP:       host,
		Port:     uint16(port),
		Protocol: "tcp",
		TLS:      false,
	}
}

func smb1TestFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

func smb1TestBuildReply(status uint32, wordCount byte, dialectIndex uint16) []byte {
	paramBytes := int(wordCount) * 2
	// 32-byte SMB1 header + 1-byte WordCount + params + 2-byte ByteCount (0).
	smb := make([]byte, 32+1+paramBytes+2)
	copy(smb[0:4], smb1MagicV1)
	smb[4] = smb1CommandNegotiate
	binary.LittleEndian.PutUint32(smb[5:9], status)
	smb[9] = 0x98 // Reply flag set
	binary.LittleEndian.PutUint16(smb[10:12], 0xC801)
	smb[32] = wordCount
	if wordCount >= 1 {
		binary.LittleEndian.PutUint16(smb[33:35], dialectIndex)
	}
	return smb1TestFrame(smb)
}

func smb1TestReadRequest(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Errorf("read netbios header: %v", err)
		return nil
	}
	if hdr[0] != 0x00 {
		t.Errorf("netbios type = 0x%02x, want 0x00", hdr[0])
		return nil
	}
	length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Errorf("read smb payload: %v", err)
		return nil
	}
	return payload
}

func TestSMBNegotiateV1Accepted(t *testing.T) {
	var gotReq []byte
	target := smb1TestStartServer(t, func(conn net.Conn) {
		gotReq = smb1TestReadRequest(t, conn)
		_, _ = conn.Write(smb1TestBuildReply(0, 17, 0))
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("result type = %T, want map[string]any", raw)
	}
	if got["complete"] != true || got["smb1_accepted"] != true || got["smb2_only"] != false || got["dialect_index"] != int64(0) {
		t.Fatalf("unexpected result: %#v", got)
	}

	// Verify request carries SMB1 COM_NEGOTIATE and single NT LM 0.12 dialect.
	if len(gotReq) < 35 || !bytes.Equal(gotReq[:4], smb1MagicV1) || gotReq[4] != smb1CommandNegotiate {
		t.Fatalf("unexpected SMB1 request header: %x", gotReq)
	}
	if !bytes.HasSuffix(gotReq, []byte("\x02NT LM 0.12\x00")) {
		t.Fatalf("SMB1 request missing NT LM 0.12 dialect: %x", gotReq)
	}
}

func TestSMBNegotiateV1SMB2Only(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = smb1TestReadRequest(t, conn)
		smb2 := make([]byte, 68)
		copy(smb2[0:4], smb1MagicV2)
		binary.LittleEndian.PutUint16(smb2[4:6], 64) // StructureSize
		_, _ = conn.Write(smb1TestFrame(smb2))
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true || got["smb1_accepted"] != false || got["smb2_only"] != true || got["dialect_index"] != int64(-1) {
		t.Fatalf("unexpected SMB2-only result: %#v", got)
	}
}

func TestSMBNegotiateV1RejectedDialectFFFF(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = smb1TestReadRequest(t, conn)
		_, _ = conn.Write(smb1TestBuildReply(0, 1, 0xFFFF))
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true || got["smb1_accepted"] != false || got["smb2_only"] != false || got["dialect_index"] != int64(0xFFFF) {
		t.Fatalf("unexpected rejected dialect result: %#v", got)
	}
}

func TestSMBNegotiateV1NonZeroStatus(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = smb1TestReadRequest(t, conn)
		// STATUS_NOT_SUPPORTED (0xC00000BB), WordCount = 0
		_, _ = conn.Write(smb1TestBuildReply(0xC00000BB, 0, 0))
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true || got["smb1_accepted"] != false || got["smb2_only"] != false || got["dialect_index"] != int64(-1) {
		t.Fatalf("unexpected error status result: %#v", got)
	}
}

func TestSMBNegotiateV1HTTPBanner(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != false || got["smb1_accepted"] != false || got["smb2_only"] != false || got["dialect_index"] != int64(-1) {
		t.Fatalf("unexpected HTTP banner result: %#v", got)
	}
}

func TestSMBNegotiateV1OversizedNetBIOSFrame(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = smb1TestReadRequest(t, conn)
		// NetBIOS Session Message claiming 4097 bytes (> 4096 cap).
		_, _ = conn.Write([]byte{0x00, 0x00, 0x10, 0x01})
	})

	raw, err := SMBNegotiateV1(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("SMBNegotiateV1 error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != false || got["smb1_accepted"] != false || got["smb2_only"] != false || got["dialect_index"] != int64(-1) {
		t.Fatalf("unexpected oversized frame result: %#v", got)
	}
}

func TestSMBNegotiateV1Validation(t *testing.T) {
	validTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 445, Protocol: "tcp"}
	if _, err := SMBNegotiateV1(context.Background(), validTarget, []any{"unexpected"}); err == nil {
		t.Fatal("expected error for non-empty args")
	}
	tlsTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 445, Protocol: "tcp", TLS: true}
	if _, err := SMBNegotiateV1(context.Background(), tlsTarget, nil); err == nil {
		t.Fatal("expected error for TLS target")
	}
	udpTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 445, Protocol: "udp"}
	if _, err := SMBNegotiateV1(context.Background(), udpTarget, nil); err == nil {
		t.Fatal("expected error for UDP target")
	}
}

func rdpNegTestBuildCC(negType byte, value uint32, includeNeg bool) []byte {
	if !includeNeg {
		// Classic 11-byte TPKT + X.224 CC without RDP_NEG_*.
		return []byte{
			0x03, 0x00, 0x00, 0x0b,
			0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		}
	}
	pkt := make([]byte, 19)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], 19)
	pkt[4] = 0x0e // LI = 14
	pkt[5] = 0xd0 // X.224 CC
	pkt[8] = 0x12
	pkt[9] = 0x34
	pkt[11] = negType
	pkt[12] = 0x00
	binary.LittleEndian.PutUint16(pkt[13:15], 8)
	binary.LittleEndian.PutUint32(pkt[15:19], value)
	return pkt
}

func rdpNegTestBuildMCSConnectResponse(encMethod, encLevel uint32) []byte {
	// SC_CORE (0x0C01, 12 bytes)
	scCore := make([]byte, 12)
	binary.LittleEndian.PutUint16(scCore[0:2], 0x0C01)
	binary.LittleEndian.PutUint16(scCore[2:4], uint16(len(scCore)))
	binary.LittleEndian.PutUint32(scCore[4:8], 0x00080004)
	binary.LittleEndian.PutUint32(scCore[8:12], 0x00000000)

	// SC_NET (0x0C03, 8 bytes)
	scNet := make([]byte, 8)
	binary.LittleEndian.PutUint16(scNet[0:2], 0x0C03)
	binary.LittleEndian.PutUint16(scNet[2:4], uint16(len(scNet)))
	binary.LittleEndian.PutUint16(scNet[4:6], 1003) // MCSChannelId
	binary.LittleEndian.PutUint16(scNet[6:8], 0)    // channelCount

	// SC_SECURITY (0x0C02): 12 bytes when none, or 12 + random/cert lengths when encrypted.
	scSecLen := 12
	if encMethod != 0 || encLevel != 0 {
		scSecLen = 20 // include 4-byte serverRandomLen(0) + 4-byte serverCertLen(0)
	}
	scSec := make([]byte, scSecLen)
	binary.LittleEndian.PutUint16(scSec[0:2], rdpNegUDServerSecurity)
	binary.LittleEndian.PutUint16(scSec[2:4], uint16(scSecLen))
	binary.LittleEndian.PutUint32(scSec[4:8], encMethod)
	binary.LittleEndian.PutUint32(scSec[8:12], encLevel)

	ud := append(append(scCore, scNet...), scSec...)

	// GCC Conference Create Response PDU (PER aligned)
	gccPDU := make([]byte, 0, 15+len(ud))
	gccPDU = append(gccPDU, 0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00)
	gccPDU = append(gccPDU, rdpNegGCCServerKey...)
	gccPDU = append(gccPDU, rdpNegEncodePERLength(len(ud))...)
	gccPDU = append(gccPDU, ud...)

	gcc := make([]byte, 0, len(rdpNegGCCOID)+2+len(gccPDU))
	gcc = append(gcc, rdpNegGCCOID...)
	gcc = append(gcc, rdpNegEncodePERLength(len(gccPDU))...)
	gcc = append(gcc, gccPDU...)

	// MCS Connect-Response (BER Application 102: 0x7F 0x66)
	domainParams := []byte{
		0x30, 0x19,
		0x02, 0x01, 0x22,
		0x02, 0x01, 0x02,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x02, 0x04, 0x20,
		0x02, 0x01, 0x02,
	}
	mcsBody := make([]byte, 0, 10+len(domainParams)+len(gcc))
	mcsBody = append(mcsBody, 0x0a, 0x01, 0x00) // result = rt-successful (0)
	mcsBody = append(mcsBody, 0x02, 0x01, 0x00) // calledConnectId = 0
	mcsBody = append(mcsBody, domainParams...)
	mcsBody = append(mcsBody, 0x04) // userData OCTET STRING
	mcsBody = append(mcsBody, rdpNegEncodeBERLength(len(gcc))...)
	mcsBody = append(mcsBody, gcc...)

	mcs := make([]byte, 0, 5+len(mcsBody))
	mcs = append(mcs, 0x7f, 0x66)
	mcs = append(mcs, rdpNegEncodeBERLength(len(mcsBody))...)
	mcs = append(mcs, mcsBody...)

	// TPKT + X.224 DT (02 f0 80) + MCS Connect-Response.
	totalLen := 4 + 3 + len(mcs)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[4] = 0x02
	pkt[5] = 0xf0
	pkt[6] = 0x80
	copy(pkt[7:], mcs)
	return pkt
}

func rdpNegTestReadTPKT(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	pkt, ok := rdpNegReadTPKT(conn, rdpNegMaxFrameBytes)
	if !ok {
		t.Errorf("failed reading client TPKT frame")
		return nil
	}
	return pkt
}

func TestRDPNegotiateProtocolSSLNonNLA(t *testing.T) {
	var gotReq []byte
	target := smb1TestStartServer(t, func(conn net.Conn) {
		gotReq = rdpNegTestReadTPKT(t, conn)
		_, _ = conn.Write(rdpNegTestBuildCC(rdpNegTypeRsp, rdpNegProtocolSSL, true))
	})

	raw, err := RDPNegotiate(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("RDPNegotiate error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true ||
		got["nla_optional"] != true ||
		got["selected_protocol"] != int64(1) ||
		got["failure_code"] != int64(0) ||
		got["has_neg_rsp"] != true ||
		got["legacy_rdp_checked"] != false ||
		got["encryption_method"] != int64(0) ||
		got["encryption_level"] != int64(0) ||
		got["encryption_label"] != "" {
		t.Fatalf("unexpected PROTOCOL_SSL result: %#v", got)
	}

	// Verify client sent requestedProtocols = PROTOCOL_SSL (0x01).
	if len(gotReq) != 19 || gotReq[5] != 0xe0 || gotReq[11] != rdpNegTypeReq {
		t.Fatalf("unexpected client X.224 CR: %x", gotReq)
	}
	if reqProto := binary.LittleEndian.Uint32(gotReq[15:19]); reqProto != rdpNegProtocolSSL {
		t.Fatalf("requestedProtocols = 0x%x, want 0x%x", reqProto, rdpNegProtocolSSL)
	}
}

func TestRDPNegotiateHybridRequiredByServer(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = rdpNegTestReadTPKT(t, conn)
		_, _ = conn.Write(rdpNegTestBuildCC(rdpNegTypeFailure, 5, true))
	})

	raw, err := RDPNegotiate(context.Background(), target, []any{map[string]any{"mode": "non_nla"}})
	if err != nil {
		t.Fatalf("RDPNegotiate error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true ||
		got["nla_optional"] != false ||
		got["selected_protocol"] != int64(-1) ||
		got["failure_code"] != int64(5) ||
		got["has_neg_rsp"] != false ||
		got["legacy_rdp_checked"] != false {
		t.Fatalf("unexpected HYBRID_REQUIRED_BY_SERVER result: %#v", got)
	}
}

func TestRDPNegotiateLegacyEncryptionLevels(t *testing.T) {
	cases := []struct {
		name       string
		includeNeg bool
		method     uint32
		level      uint32
		wantLabel  string
		wantHasNeg bool
	}{
		{name: "none", includeNeg: true, method: 0, level: 0, wantLabel: "none", wantHasNeg: true},
		{name: "low", includeNeg: true, method: 1, level: 1, wantLabel: "low", wantHasNeg: true},
		{name: "client_compatible", includeNeg: true, method: 2, level: 2, wantLabel: "client_compatible", wantHasNeg: true},
		{name: "high", includeNeg: true, method: 2, level: 3, wantLabel: "high", wantHasNeg: true},
		{name: "fips", includeNeg: true, method: 16, level: 4, wantLabel: "fips", wantHasNeg: true},
		{name: "classic_x224_cc_high", includeNeg: false, method: 2, level: 3, wantLabel: "high", wantHasNeg: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotCR, gotMCS []byte
			target := smb1TestStartServer(t, func(conn net.Conn) {
				gotCR = rdpNegTestReadTPKT(t, conn)
				_, _ = conn.Write(rdpNegTestBuildCC(rdpNegTypeRsp, rdpNegProtocolRDP, tc.includeNeg))
				gotMCS = rdpNegTestReadTPKT(t, conn)
				_, _ = conn.Write(rdpNegTestBuildMCSConnectResponse(tc.method, tc.level))
			})

			raw, err := RDPNegotiate(context.Background(), target, []any{map[string]any{"mode": "legacy_encryption"}})
			if err != nil {
				t.Fatalf("RDPNegotiate error: %v", err)
			}
			got := raw.(map[string]any)
			if got["complete"] != true ||
				got["nla_optional"] != true ||
				got["selected_protocol"] != int64(0) ||
				got["failure_code"] != int64(0) ||
				got["has_neg_rsp"] != tc.wantHasNeg ||
				got["legacy_rdp_checked"] != true ||
				got["encryption_method"] != int64(tc.method) ||
				got["encryption_level"] != int64(tc.level) ||
				got["encryption_label"] != tc.wantLabel {
				t.Fatalf("unexpected legacy RDP result: %#v", got)
			}

			// Verify client requested PROTOCOL_RDP (0) in X.224 CR.
			if len(gotCR) != 19 || binary.LittleEndian.Uint32(gotCR[15:19]) != rdpNegProtocolRDP {
				t.Fatalf("client CR did not request PROTOCOL_RDP: %x", gotCR)
			}
			// Verify client sent TPKT + X.224 DT + MCS Connect-Initial (0x7F 0x65) containing "Duca" and CS_CORE/CS_SECURITY/CS_NET.
			if len(gotMCS) < 10 || gotMCS[4] != 0x02 || gotMCS[5] != 0xf0 || gotMCS[6] != 0x80 || gotMCS[7] != 0x7f || gotMCS[8] != 0x65 {
				t.Fatalf("unexpected client MCS Connect-Initial header: %x", gotMCS[:min(16, len(gotMCS))])
			}
			if !bytes.Contains(gotMCS, rdpNegGCCClientKey) {
				t.Fatalf("client MCS Connect-Initial missing GCC Duca key")
			}
			if !bytes.Contains(gotMCS, []byte{0x01, 0xc0}) || !bytes.Contains(gotMCS, []byte{0x02, 0xc0}) || !bytes.Contains(gotMCS, []byte{0x03, 0xc0}) {
				t.Fatalf("client MCS Connect-Initial missing CS_CORE/CS_SECURITY/CS_NET blocks")
			}
		})
	}
}

func TestRDPNegotiateLegacyEncryptionSSLRequired(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = rdpNegTestReadTPKT(t, conn)
		// SSL_REQUIRED_BY_SERVER (1)
		_, _ = conn.Write(rdpNegTestBuildCC(rdpNegTypeFailure, 1, true))
	})

	raw, err := RDPNegotiate(context.Background(), target, []any{map[string]any{"mode": "legacy_encryption"}})
	if err != nil {
		t.Fatalf("RDPNegotiate error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true ||
		got["nla_optional"] != false ||
		got["selected_protocol"] != int64(-1) ||
		got["failure_code"] != int64(1) ||
		got["legacy_rdp_checked"] != false ||
		got["encryption_label"] != "" {
		t.Fatalf("unexpected SSL_REQUIRED result: %#v", got)
	}
}

func TestRDPNegotiateNonRDPHTTPListener(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	})

	raw, err := RDPNegotiate(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("RDPNegotiate error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != false ||
		got["nla_optional"] != false ||
		got["selected_protocol"] != int64(-1) ||
		got["failure_code"] != int64(0) ||
		got["has_neg_rsp"] != false ||
		got["legacy_rdp_checked"] != false ||
		got["encryption_label"] != "" {
		t.Fatalf("unexpected non-RDP HTTP result: %#v", got)
	}
}

func TestRDPNegotiateHybridSelectedInRsp(t *testing.T) {
	target := smb1TestStartServer(t, func(conn net.Conn) {
		_ = rdpNegTestReadTPKT(t, conn)
		_, _ = conn.Write(rdpNegTestBuildCC(rdpNegTypeRsp, rdpNegProtocolHybrid, true))
	})

	raw, err := RDPNegotiate(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("RDPNegotiate error: %v", err)
	}
	got := raw.(map[string]any)
	if got["complete"] != true ||
		got["nla_optional"] != false ||
		got["selected_protocol"] != int64(2) ||
		got["failure_code"] != int64(0) ||
		got["has_neg_rsp"] != true {
		t.Fatalf("unexpected PROTOCOL_HYBRID result: %#v", got)
	}
}

func TestRDPNegotiateLargeServerSecurityAndMCSConnectInitialStructure(t *testing.T) {
	// Verify client MCS Connect-Initial parses cleanly with BER + PER + TS_UD_HEADER blocks.
	pkt := rdpNegBuildMCSConnectInitial()
	if len(pkt) < 10 || pkt[0] != 0x03 || pkt[1] != 0x00 || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		t.Fatalf("invalid TPKT framing on MCS Connect-Initial")
	}
	if pkt[4] != 0x02 || pkt[5] != 0xf0 || pkt[6] != 0x80 {
		t.Fatalf("invalid X.224 DT header on MCS Connect-Initial")
	}
	tag, body, tail, ok := rdpNegReadBERTLV(pkt[7:])
	if !ok || len(tail) != 0 || !bytes.Equal(tag, []byte{0x7f, 0x65}) {
		t.Fatalf("invalid MCS Connect-Initial BER envelope: ok=%v tail=%d tag=%x", ok, len(tail), tag)
	}
	// Walk all 7 BER fields: calling, called, upwardFlag, targetParams, minParams, maxParams, userData.
	expectedTags := []byte{0x04, 0x04, 0x01, 0x30, 0x30, 0x30, 0x04}
	rem := body
	var gcc []byte
	for i, wantTag := range expectedTags {
		ftag, fval, next, fok := rdpNegReadBERTLV(rem)
		if !fok || len(ftag) != 1 || ftag[0] != wantTag {
			t.Fatalf("MCS Connect-Initial field %d: ok=%v tag=%x want=%02x", i, fok, ftag, wantTag)
		}
		if i == 6 {
			gcc = fval
		}
		rem = next
	}
	if len(rem) != 0 {
		t.Fatalf("trailing bytes in MCS Connect-Initial: %d", len(rem))
	}
	if !bytes.HasPrefix(gcc, rdpNegGCCOID) {
		t.Fatalf("GCC missing OID prefix")
	}
	pduLen, consumed, ok := rdpNegReadPERLength(gcc[len(rdpNegGCCOID):])
	if !ok || len(rdpNegGCCOID)+consumed+pduLen != len(gcc) {
		t.Fatalf("GCC PER PDU length mismatch: ok=%v len=%d", ok, pduLen)
	}
	pdu := gcc[len(rdpNegGCCOID)+consumed:]
	idx := bytes.Index(pdu, rdpNegGCCClientKey)
	if idx < 0 {
		t.Fatalf("GCC missing Duca key")
	}
	afterKey := pdu[idx+len(rdpNegGCCClientKey):]
	udLen, udConsumed, ok := rdpNegReadPERLength(afterKey)
	if !ok || udConsumed+udLen != len(afterKey) {
		t.Fatalf("GCC userData PER length mismatch: ok=%v len=%d", ok, udLen)
	}
	blocks := afterKey[udConsumed:]
	var seenTypes []uint16
	for len(blocks) > 0 {
		if len(blocks) < 4 {
			t.Fatalf("truncated TS_UD_HEADER")
		}
		udType := binary.LittleEndian.Uint16(blocks[0:2])
		udSize := int(binary.LittleEndian.Uint16(blocks[2:4]))
		if udSize < 4 || udSize > len(blocks) {
			t.Fatalf("invalid TS_UD block size %d (rem %d)", udSize, len(blocks))
		}
		seenTypes = append(seenTypes, udType)
		blocks = blocks[udSize:]
	}
	if len(seenTypes) != 3 || seenTypes[0] != rdpNegUDClientCore || seenTypes[1] != rdpNegUDClientSecurity || seenTypes[2] != rdpNegUDClientNetwork {
		t.Fatalf("unexpected client UD block types: %x", seenTypes)
	}

	// Now test parsing a large Server Security Data block (~512 bytes) with 2-byte BER and PER lengths.
	scSec := make([]byte, 512)
	binary.LittleEndian.PutUint16(scSec[0:2], rdpNegUDServerSecurity)
	binary.LittleEndian.PutUint16(scSec[2:4], uint16(len(scSec)))
	binary.LittleEndian.PutUint32(scSec[4:8], 2)  // 128-bit
	binary.LittleEndian.PutUint32(scSec[8:12], 3) // High

	gccPDU := append([]byte{0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00}, rdpNegGCCServerKey...)
	gccPDU = append(gccPDU, rdpNegEncodePERLength(len(scSec))...)
	gccPDU = append(gccPDU, scSec...)
	gccResp := append(append([]byte{}, rdpNegGCCOID...), rdpNegEncodePERLength(len(gccPDU))...)
	gccResp = append(gccResp, gccPDU...)

	method, level, parsed := rdpNegParseGCCServerSecurity(gccResp)
	if !parsed || method != 2 || level != 3 {
		t.Fatalf("large SC_SECURITY parse failed: parsed=%v method=%d level=%d", parsed, method, level)
	}
}

func TestRDPNegotiateValidation(t *testing.T) {
	validTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 3389, Protocol: "tcp"}
	if _, err := RDPNegotiate(context.Background(), validTarget, []any{map[string]any{"mode": "invalid"}}); err == nil {
		t.Fatal("expected error for unsupported mode")
	}
	if _, err := RDPNegotiate(context.Background(), validTarget, []any{"not-a-map"}); err == nil {
		t.Fatal("expected error for non-map options")
	}
	if _, err := RDPNegotiate(context.Background(), validTarget, []any{map[string]any{}, map[string]any{}}); err == nil {
		t.Fatal("expected error for too many arguments")
	}
	tlsTarget := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 3389, Protocol: "tcp", TLS: true}
	if _, err := RDPNegotiate(context.Background(), tlsTarget, nil); err == nil {
		t.Fatal("expected error for TLS target")
	}
}
