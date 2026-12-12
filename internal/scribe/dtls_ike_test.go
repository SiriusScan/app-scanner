package scribe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

func dtlsWireTestStartUDPServer(t *testing.T, handler func(pc net.PacketConn)) (sdk.Target, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(pc)
	}()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = pc.Close()
			<-done
		})
	}
	target := sdk.Target{
		Host:     "127.0.0.1",
		IP:       "127.0.0.1",
		Port:     uint16(addr.Port),
		Protocol: "udp",
	}
	return target, cleanup
}

func dtlsWireTestBuildRecord(contentType byte, version uint16, seq uint64, fragment []byte) []byte {
	rec := make([]byte, dtlsWireRecordHeaderLen+len(fragment))
	rec[0] = contentType
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], 0)
	rec[5] = byte(seq >> 40)
	rec[6] = byte(seq >> 32)
	rec[7] = byte(seq >> 24)
	rec[8] = byte(seq >> 16)
	rec[9] = byte(seq >> 8)
	rec[10] = byte(seq)
	binary.BigEndian.PutUint16(rec[11:13], uint16(len(fragment)))
	copy(rec[dtlsWireRecordHeaderLen:], fragment)
	return rec
}

func dtlsWireTestBuildHandshake(msgType byte, msgSeq uint16, body []byte) []byte {
	hs := make([]byte, dtlsWireHandshakeHeaderLen+len(body))
	hs[0] = msgType
	n := len(body)
	hs[1], hs[2], hs[3] = byte(n>>16), byte(n>>8), byte(n)
	binary.BigEndian.PutUint16(hs[4:6], msgSeq)
	hs[6], hs[7], hs[8] = 0, 0, 0
	hs[9], hs[10], hs[11] = byte(n>>16), byte(n>>8), byte(n)
	copy(hs[dtlsWireHandshakeHeaderLen:], body)
	return hs
}

func dtlsWireTestBuildServerHello(version uint16, msgSeq uint16, recordSeq uint64) []byte {
	body := make([]byte, 38)
	binary.BigEndian.PutUint16(body[0:2], version)
	for i := 2; i < 34; i++ {
		body[i] = byte(i)
	}
	body[34] = 0 // session_id len
	binary.BigEndian.PutUint16(body[35:37], 0x002f)
	body[37] = 0 // compression method
	hs := dtlsWireTestBuildHandshake(dtlsWireHandshakeServerHello, msgSeq, body)
	return dtlsWireTestBuildRecord(dtlsWireRecordHandshake, version, recordSeq, hs)
}

func dtlsWireTestBuildHelloVerifyRequest(version uint16, cookie []byte) []byte {
	body := make([]byte, 3+len(cookie))
	binary.BigEndian.PutUint16(body[0:2], version)
	body[2] = byte(len(cookie))
	copy(body[3:], cookie)
	hs := dtlsWireTestBuildHandshake(dtlsWireHandshakeHelloVerifyRequest, 0, body)
	return dtlsWireTestBuildRecord(dtlsWireRecordHandshake, version, 0, hs)
}

func dtlsWireTestExtractClientHello(pkt []byte) (recordVer uint16, recordSeq uint64, msgSeq uint16, clientVer uint16, random, cookie []byte, err error) {
	if len(pkt) < dtlsWireRecordHeaderLen+dtlsWireHandshakeHeaderLen+36 {
		return 0, 0, 0, 0, nil, nil, fmt.Errorf("ClientHello too short: %d bytes", len(pkt))
	}
	if pkt[0] != dtlsWireRecordHandshake {
		return 0, 0, 0, 0, nil, nil, fmt.Errorf("expected handshake record type 22, got %d", pkt[0])
	}
	recordVer = binary.BigEndian.Uint16(pkt[1:3])
	recordSeq = uint64(pkt[5])<<40 | uint64(pkt[6])<<32 | uint64(pkt[7])<<24 |
		uint64(pkt[8])<<16 | uint64(pkt[9])<<8 | uint64(pkt[10])
	hs := pkt[dtlsWireRecordHeaderLen:]
	if hs[0] != dtlsWireHandshakeClientHello {
		return 0, 0, 0, 0, nil, nil, fmt.Errorf("expected ClientHello msg_type 1, got %d", hs[0])
	}
	msgSeq = binary.BigEndian.Uint16(hs[4:6])
	body := hs[dtlsWireHandshakeHeaderLen:]
	clientVer = binary.BigEndian.Uint16(body[0:2])
	sessLen := int(body[34])
	cookieLenOff := 35 + sessLen
	if cookieLenOff >= len(body) {
		return 0, 0, 0, 0, nil, nil, fmt.Errorf("ClientHello truncated before cookie length")
	}
	cookieLen := int(body[cookieLenOff])
	if cookieLenOff+1+cookieLen > len(body) {
		return 0, 0, 0, 0, nil, nil, fmt.Errorf("ClientHello truncated inside cookie")
	}
	// Keep both fields independent of the buffer reused for the next datagram.
	random = bytes.Clone(body[2:34])
	cookie = bytes.Clone(body[cookieLenOff+1 : cookieLenOff+1+cookieLen])
	return recordVer, recordSeq, msgSeq, clientVer, random, cookie, nil
}

func TestDTLSWireProbeDirectDTLS10ServerHello(t *testing.T) {
	var seenRecordVer, seenClientVer, seenMsgSeq uint16
	var seenRecordSeq uint64
	var seenCookie []byte
	var parseErr error

	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		seenRecordVer, seenRecordSeq, seenMsgSeq, seenClientVer, _, seenCookie, parseErr = dtlsWireTestExtractClientHello(buf[:n])
		if parseErr != nil {
			return
		}
		// Coalesce ServerHello + ServerHelloDone in one UDP datagram.
		sh := dtlsWireTestBuildServerHello(dtlsWireVersion10, 0, 0)
		shd := dtlsWireTestBuildRecord(dtlsWireRecordHandshake, dtlsWireVersion10, 1, dtlsWireTestBuildHandshake(14, 1, nil))
		resp := append(sh, shd...)
		_, _ = pc.WriteTo(resp, peer)
	})
	defer cleanup()

	raw, err := DTLSWireProbe(context.Background(), target, nil)
	cleanup()
	if err != nil {
		t.Fatalf("DTLSWireProbe returned error: %v", err)
	}
	if parseErr != nil {
		t.Fatalf("server failed parsing ClientHello: %v", parseErr)
	}
	res := raw.(map[string]any)

	if seenRecordVer != dtlsWireVersion10 || seenClientVer != dtlsWireVersion10 {
		t.Fatalf("expected DTLS 1.0 (0xfeff) in record and ClientHello, got 0x%04x / 0x%04x", seenRecordVer, seenClientVer)
	}
	if seenRecordSeq != 0 || seenMsgSeq != 0 || len(seenCookie) != 0 {
		t.Fatalf("expected initial seq=0, msg_seq=0, empty cookie; got seq=%d msg_seq=%d cookieLen=%d", seenRecordSeq, seenMsgSeq, len(seenCookie))
	}
	if res["complete"] != true || res["accepted"] != true {
		t.Fatalf("expected complete=true accepted=true, got %#v", res)
	}
	if res["protocol_version"] != "DTLS 1.0" || res["protocol_code"] != int64(0xfeff) {
		t.Fatalf("unexpected version fields: %#v", res)
	}
	if res["cookie_verified"] != false || res["alert_received"] != false || res["alert_description"] != int64(0) {
		t.Fatalf("unexpected cookie/alert fields: %#v", res)
	}
}

func TestDTLSWireProbePreservesClientHelloRandomOnRetry(t *testing.T) {
	const alertIllegalParameter byte = 47
	var initialRandom []byte
	var retryRecordSeq uint64
	var retryMsgSeq uint16
	var retryCookie []byte
	var parseErr error

	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)

		// Flight 1: ClientHello without cookie.
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _, msgSeq1, _, random, cookie1, err := dtlsWireTestExtractClientHello(buf[:n])
		if err != nil {
			parseErr = err
			return
		}
		if msgSeq1 != 0 || len(cookie1) != 0 {
			return
		}
		initialRandom = random
		// The mock uses the initial ClientHello random as its cookie.
		_, _ = pc.WriteTo(dtlsWireTestBuildHelloVerifyRequest(dtlsWireVersion10, initialRandom), peer)

		// Flight 2: ClientHello with echoed cookie.
		n, peer, err = pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var retryRandom []byte
		_, retryRecordSeq, retryMsgSeq, _, retryRandom, retryCookie, err = dtlsWireTestExtractClientHello(buf[:n])
		if err != nil {
			parseErr = err
			return
		}
		if !bytes.Equal(retryRandom, initialRandom) || !bytes.Equal(retryCookie, initialRandom) {
			alert := dtlsWireTestBuildRecord(dtlsWireRecordAlert, dtlsWireVersion10, 1, []byte{2, alertIllegalParameter})
			_, _ = pc.WriteTo(alert, peer)
			return
		}
		_, _ = pc.WriteTo(dtlsWireTestBuildServerHello(dtlsWireVersion10, 1, 1), peer)
	})
	defer cleanup()

	raw, err := DTLSWireProbe(context.Background(), target, nil)
	cleanup()
	if err != nil {
		t.Fatalf("DTLSWireProbe returned error: %v", err)
	}
	if parseErr != nil {
		t.Fatalf("server failed parsing ClientHello: %v", parseErr)
	}
	res := raw.(map[string]any)

	if retryRecordSeq != 1 || retryMsgSeq != 1 {
		t.Fatalf("expected retry recordSeq=1 msgSeq=1, got %d / %d", retryRecordSeq, retryMsgSeq)
	}
	if !bytes.Equal(retryCookie, initialRandom) {
		t.Fatalf("cookie mismatch: got %x want %x", retryCookie, initialRandom)
	}
	if res["complete"] != true || res["accepted"] != true || res["cookie_verified"] != true {
		t.Fatalf("expected complete=true accepted=true cookie_verified=true, got %#v", res)
	}
	if res["protocol_version"] != "DTLS 1.0" || res["protocol_code"] != int64(0xfeff) {
		t.Fatalf("unexpected version fields: %#v", res)
	}
	if res["alert_received"] != false {
		t.Fatalf("expected alert_received=false, got %#v", res)
	}
}

func TestDTLSWireProbeDTLS12ServerHelloNotAccepted(t *testing.T) {
	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		_, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(dtlsWireTestBuildServerHello(dtlsWireVersion12, 0, 0), peer)
	})
	defer cleanup()

	raw, err := DTLSWireProbe(context.Background(), target, nil)
	cleanup()
	if err != nil {
		t.Fatalf("DTLSWireProbe returned error: %v", err)
	}
	res := raw.(map[string]any)

	if res["complete"] != true || res["accepted"] != false {
		t.Fatalf("expected complete=true accepted=false for DTLS 1.2, got %#v", res)
	}
	if res["protocol_version"] != "DTLS 1.2" || res["protocol_code"] != int64(0xfefd) {
		t.Fatalf("unexpected DTLS 1.2 version fields: %#v", res)
	}
	if res["alert_received"] != false {
		t.Fatalf("expected alert_received=false, got %#v", res)
	}
}

func TestDTLSWireProbeAlert(t *testing.T) {
	const alertProtocolVersion byte = 70
	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		_, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		alertRec := dtlsWireTestBuildRecord(dtlsWireRecordAlert, dtlsWireVersion12, 0, []byte{2, alertProtocolVersion})
		_, _ = pc.WriteTo(alertRec, peer)
	})
	defer cleanup()

	raw, err := DTLSWireProbe(context.Background(), target, nil)
	cleanup()
	if err != nil {
		t.Fatalf("DTLSWireProbe returned error: %v", err)
	}
	res := raw.(map[string]any)

	if res["complete"] != true || res["accepted"] != false {
		t.Fatalf("expected complete=true accepted=false on alert, got %#v", res)
	}
	if res["alert_received"] != true || res["alert_description"] != int64(alertProtocolVersion) {
		t.Fatalf("expected alert_received=true description=70, got %#v", res)
	}
	if res["protocol_code"] != int64(0) || res["protocol_version"] != "" {
		t.Fatalf("expected empty protocol fields on alert, got %#v", res)
	}
}

func TestDTLSWireProbeTimeout(t *testing.T) {
	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		_, _, _ = pc.ReadFrom(buf)
		// Deliberately remain silent to trigger timeout.
	})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	raw, err := DTLSWireProbe(ctx, target, nil)
	cleanup()
	if err != nil {
		t.Fatalf("expected nil error on UDP timeout, got: %v", err)
	}
	res := raw.(map[string]any)
	if res["complete"] != false || res["accepted"] != false || res["alert_received"] != false {
		t.Fatalf("expected incomplete result on timeout, got %#v", res)
	}
}

func TestDTLSWireProbeValidation(t *testing.T) {
	tcpTarget := sdk.Target{Host: "127.0.0.1", Port: 4433, Protocol: "tcp"}
	if _, err := DTLSWireProbe(context.Background(), tcpTarget, nil); err == nil {
		t.Fatalf("expected error for TCP target")
	}
	zeroPort := sdk.Target{Host: "127.0.0.1", Port: 0, Protocol: "udp"}
	if _, err := DTLSWireProbe(context.Background(), zeroPort, nil); err == nil {
		t.Fatalf("expected error for port 0 target")
	}
	validTarget := sdk.Target{Host: "127.0.0.1", Port: 4433, Protocol: "udp"}
	if _, err := DTLSWireProbe(context.Background(), validTarget, []any{"invalid"}); err == nil {
		t.Fatalf("expected error for non-map options")
	}
}

// --- IPsec IKEv1 tests ---

func ipsecIKETestBuildTLVAttr(attrType uint16, val []byte) []byte {
	out := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(out[0:2], attrType&0x7fff) // AF=0 (TLV)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(val)))
	copy(out[4:], val)
	return out
}

func ipsecIKETestBuildMainModeReply(initCookie []byte, encrID, hashID, dhGroup uint16, useTLVLife bool) []byte {
	attrs := make([]byte, 0, 32)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrEncr, encrID)
	if encrID == ipsecIKEEncrAES {
		attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrKeyLength, ipsecIKEAES128Bits)
	}
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrHash, hashID)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrAuth, ipsecIKEAuthPSK)
	if useTLVLife {
		// Insert a 4-byte TLV Life Duration before Group Description to verify TLV walker.
		attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrLifeType, ipsecIKELifeSecs)
		attrs = append(attrs, ipsecIKETestBuildTLVAttr(ipsecIKEAttrLifeDuration, []byte{0x00, 0x00, 0x70, 0x80})...)
	}
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrDHGroup, dhGroup)
	if !useTLVLife {
		attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrLifeType, ipsecIKELifeSecs)
		attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrLifeDuration, ipsecIKELife28800)
	}

	transform := make([]byte, 8+len(attrs))
	transform[0] = ipsecIKEPayloadNone
	binary.BigEndian.PutUint16(transform[2:4], uint16(len(transform)))
	transform[4] = 1
	transform[5] = ipsecIKETransformKeyIKE
	copy(transform[8:], attrs)

	proposal := make([]byte, 8+len(transform))
	proposal[0] = ipsecIKEPayloadNone
	binary.BigEndian.PutUint16(proposal[2:4], uint16(len(proposal)))
	proposal[4] = 1
	proposal[5] = ipsecIKEProtoISAKMP
	proposal[6] = 0
	proposal[7] = 1
	copy(proposal[8:], transform)

	sa := make([]byte, 12+len(proposal))
	sa[0] = ipsecIKEPayloadNone
	binary.BigEndian.PutUint16(sa[2:4], uint16(len(sa)))
	binary.BigEndian.PutUint32(sa[4:8], ipsecIKEDOIIPsec)
	binary.BigEndian.PutUint32(sa[8:12], ipsecIKESituationIdentity)
	copy(sa[12:], proposal)

	pkt := make([]byte, ipsecIKEHeaderLen+len(sa))
	copy(pkt[0:8], initCookie)
	copy(pkt[8:16], []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04})
	pkt[16] = ipsecIKEPayloadSA
	pkt[17] = ipsecIKEVersion10
	pkt[18] = ipsecIKEExchangeMainMode
	pkt[19] = 0
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[ipsecIKEHeaderLen:], sa)
	return pkt
}

func ipsecIKETestBuildV1Notify(initCookie []byte, notifyType uint16) []byte {
	// Generic header (4) + DOI (4) + Proto (1) + SPI Size (1) + Notify Message Type (2) = 12 bytes.
	notify := make([]byte, 12)
	notify[0] = ipsecIKEPayloadNone
	binary.BigEndian.PutUint16(notify[2:4], uint16(len(notify)))
	binary.BigEndian.PutUint32(notify[4:8], ipsecIKEDOIIPsec)
	notify[8] = ipsecIKEProtoISAKMP
	notify[9] = 0
	binary.BigEndian.PutUint16(notify[10:12], notifyType)

	pkt := make([]byte, ipsecIKEHeaderLen+len(notify))
	copy(pkt[0:8], initCookie)
	copy(pkt[8:16], []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
	pkt[16] = ipsecIKEPayloadNotifyV1
	pkt[17] = ipsecIKEVersion10
	pkt[18] = ipsecIKEExchangeInfo
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[ipsecIKEHeaderLen:], notify)
	return pkt
}

func ipsecIKETestBuildV2Rejection(initCookie []byte, notifyType uint16) []byte {
	// RFC 7296 §3.10: Generic header (4) + Proto (1) + SPI Size (1) + Notify Message Type (2) = 8 bytes.
	notify := make([]byte, 8)
	notify[0] = ipsecIKEPayloadNone
	binary.BigEndian.PutUint16(notify[2:4], uint16(len(notify)))
	notify[4] = 0 // Protocol ID = 0 (IKE)
	notify[5] = 0 // SPI Size = 0
	binary.BigEndian.PutUint16(notify[6:8], notifyType)

	pkt := make([]byte, ipsecIKEHeaderLen+len(notify))
	copy(pkt[0:8], initCookie)
	pkt[16] = ipsecIKEPayloadNotifyV2
	pkt[17] = 0x20 // IKEv2 major=2 minor=0
	pkt[18] = 34   // IKE_SA_INIT
	pkt[19] = 0x20 // Response flag
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[ipsecIKEHeaderLen:], notify)
	return pkt
}

func TestIPsecIKEProbeMainModeAcceptance(t *testing.T) {
	cases := []struct {
		name       string
		encrOpt    string
		dhOpt      int64
		wantEncr   uint16
		wantDH     uint16
		useTLVLife bool
	}{
		{name: "DES_MODP1", encrOpt: "des", dhOpt: 1, wantEncr: 1, wantDH: 1},
		{name: "DES_MODP2", encrOpt: "des", dhOpt: 2, wantEncr: 1, wantDH: 2},
		{name: "3DES_MODP2", encrOpt: "3des", dhOpt: 2, wantEncr: 5, wantDH: 2},
		{name: "AES128_MODP14_TLV", encrOpt: "aes128", dhOpt: 14, wantEncr: 7, wantDH: 14, useTLVLife: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotReq []byte
			target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
				_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				n, peer, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				gotReq = append([]byte(nil), buf[:n]...)
				if n < ipsecIKEHeaderLen {
					return
				}
				reply := ipsecIKETestBuildMainModeReply(buf[0:8], tc.wantEncr, ipsecIKEHashSHA1, tc.wantDH, tc.useTLVLife)
				_, _ = pc.WriteTo(reply, peer)
			})
			defer cleanup()

			raw, err := IPsecIKEProbe(context.Background(), target, []any{map[string]any{
				"encr":     tc.encrOpt,
				"dh_group": tc.dhOpt,
			}})
			cleanup()
			if err != nil {
				t.Fatalf("IPsecIKEProbe returned error: %v", err)
			}

			// Verify outbound request wire format.
			if len(gotReq) < ipsecIKEHeaderLen+28 {
				t.Fatalf("request packet too short: %d bytes", len(gotReq))
			}
			if bytes.Equal(gotReq[0:8], make([]byte, 8)) {
				t.Fatalf("initiator cookie must be non-zero")
			}
			if !bytes.Equal(gotReq[8:16], make([]byte, 8)) {
				t.Fatalf("responder cookie in request must be zero")
			}
			if gotReq[16] != ipsecIKEPayloadSA || gotReq[17] != ipsecIKEVersion10 || gotReq[18] != ipsecIKEExchangeMainMode || gotReq[19] != 0 {
				t.Fatalf("unexpected ISAKMP header fields: next=%d ver=0x%02x exch=%d flags=0x%02x",
					gotReq[16], gotReq[17], gotReq[18], gotReq[19])
			}
			if int(binary.BigEndian.Uint32(gotReq[24:28])) != len(gotReq) {
				t.Fatalf("ISAKMP length field mismatch")
			}
			// Verify our own parser extracts the exact proposed attributes from the request SA.
			reqSA := ipsecIKEParseSA(gotReq[ipsecIKEHeaderLen+4:])
			if !reqSA.valid || reqSA.selectedEncrID != int64(tc.wantEncr) || reqSA.selectedDHGroup != int64(tc.wantDH) || reqSA.selectedHashID != int64(ipsecIKEHashSHA1) {
				t.Fatalf("outbound SA proposal mismatch: %+v", reqSA)
			}

			// Verify parsed response map.
			res := raw.(map[string]any)
			if res["complete"] != true || res["ikev1_accepted"] != true {
				t.Fatalf("expected complete=true ikev1_accepted=true, got %#v", res)
			}
			if res["major_version"] != int64(1) || res["exchange_type"] != int64(2) {
				t.Fatalf("unexpected version/exchange: %#v", res)
			}
			if res["selected_encr_id"] != int64(tc.wantEncr) || res["selected_dh_group"] != int64(tc.wantDH) {
				t.Fatalf("unexpected selected params: got encr=%v dh=%v want encr=%d dh=%d",
					res["selected_encr_id"], res["selected_dh_group"], tc.wantEncr, tc.wantDH)
			}
			if res["selected_hash_id"] != int64(ipsecIKEHashSHA1) || res["notify_type"] != int64(0) {
				t.Fatalf("unexpected hash/notify: %#v", res)
			}
		})
	}
}

func TestIPsecIKEProbeNotifyNoProposalChosen(t *testing.T) {
	const notifyNoProposalChosen uint16 = 14
	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, peer, err := pc.ReadFrom(buf)
		if err != nil || n < ipsecIKEHeaderLen {
			return
		}
		_, _ = pc.WriteTo(ipsecIKETestBuildV1Notify(buf[0:8], notifyNoProposalChosen), peer)
	})
	defer cleanup()

	raw, err := IPsecIKEProbe(context.Background(), target, []any{map[string]any{
		"encr":     "des",
		"dh_group": int64(1),
	}})
	cleanup()
	if err != nil {
		t.Fatalf("IPsecIKEProbe returned error: %v", err)
	}
	res := raw.(map[string]any)
	if res["complete"] != true || res["ikev1_accepted"] != false {
		t.Fatalf("expected complete=true ikev1_accepted=false, got %#v", res)
	}
	if res["major_version"] != int64(1) || res["exchange_type"] != int64(5) || res["notify_type"] != int64(14) {
		t.Fatalf("unexpected notify response: %#v", res)
	}
	if res["selected_encr_id"] != int64(0) || res["selected_dh_group"] != int64(0) {
		t.Fatalf("expected zero selected params on Notify, got %#v", res)
	}
}

func TestIPsecIKEProbeIKEv2Rejection(t *testing.T) {
	const notifyInvalidMajorVersion uint16 = 5
	target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, peer, err := pc.ReadFrom(buf)
		if err != nil || n < ipsecIKEHeaderLen {
			return
		}
		_, _ = pc.WriteTo(ipsecIKETestBuildV2Rejection(buf[0:8], notifyInvalidMajorVersion), peer)
	})
	defer cleanup()

	raw, err := IPsecIKEProbe(context.Background(), target, []any{map[string]any{
		"encr":     "aes128",
		"dh_group": int64(14),
	}})
	cleanup()
	if err != nil {
		t.Fatalf("IPsecIKEProbe returned error: %v", err)
	}
	res := raw.(map[string]any)
	if res["complete"] != true || res["ikev1_accepted"] != false {
		t.Fatalf("expected complete=true ikev1_accepted=false for IKEv2 reply, got %#v", res)
	}
	if res["major_version"] != int64(2) || res["exchange_type"] != int64(34) || res["notify_type"] != int64(5) {
		t.Fatalf("unexpected IKEv2 rejection result: %#v", res)
	}
}

func TestIPsecIKEProbeCookieMismatchAndTimeout(t *testing.T) {
	t.Run("cookie_mismatch", func(t *testing.T) {
		target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
			_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4096)
			n, peer, err := pc.ReadFrom(buf)
			if err != nil || n < ipsecIKEHeaderLen {
				return
			}
			wrongCookie := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
			if bytes.Equal(buf[0:8], wrongCookie) {
				wrongCookie[0] = 0xaa
			}
			_, _ = pc.WriteTo(ipsecIKETestBuildMainModeReply(wrongCookie, 7, 2, 14, false), peer)
		})
		defer cleanup()

		raw, err := IPsecIKEProbe(context.Background(), target, nil)
		cleanup()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res := raw.(map[string]any)
		if res["complete"] != false || res["ikev1_accepted"] != false {
			t.Fatalf("expected complete=false on cookie mismatch, got %#v", res)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		target, cleanup := dtlsWireTestStartUDPServer(t, func(pc net.PacketConn) {
			_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4096)
			_, _, _ = pc.ReadFrom(buf)
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()

		raw, err := IPsecIKEProbe(ctx, target, nil)
		cleanup()
		if err != nil {
			t.Fatalf("expected nil error on UDP timeout, got %v", err)
		}
		res := raw.(map[string]any)
		if res["complete"] != false || res["ikev1_accepted"] != false {
			t.Fatalf("expected incomplete result on timeout, got %#v", res)
		}
	})
}

func TestIPsecIKEProbeValidation(t *testing.T) {
	tcpTarget := sdk.Target{Host: "127.0.0.1", Port: 500, Protocol: "tcp"}
	if _, err := IPsecIKEProbe(context.Background(), tcpTarget, nil); err == nil {
		t.Fatalf("expected error for TCP target")
	}
	zeroPort := sdk.Target{Host: "127.0.0.1", Port: 0, Protocol: "udp"}
	if _, err := IPsecIKEProbe(context.Background(), zeroPort, nil); err == nil {
		t.Fatalf("expected error for port 0 target")
	}
	validTarget := sdk.Target{Host: "127.0.0.1", Port: 500, Protocol: "udp"}
	if _, err := IPsecIKEProbe(context.Background(), validTarget, []any{map[string]any{"encr": "rc4"}}); err == nil {
		t.Fatalf("expected error for unsupported encr")
	}
	if _, err := IPsecIKEProbe(context.Background(), validTarget, []any{map[string]any{"dh_group": int64(5)}}); err == nil {
		t.Fatalf("expected error for unsupported dh_group")
	}
}
