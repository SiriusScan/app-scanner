package scribe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

// Registered capability names for DTLS and IPsec IKE pre-auth posture probes.
const (
	CapDTLSWireProbe = "dtls.wire_probe"
	CapIPsecIKEProbe = "ipsec.ike_probe"
)

const (
	dtlsWireDialTimeout      = 4 * time.Second
	dtlsWireReadTimeout      = 2 * time.Second
	dtlsWireMaxDatagramBytes = 4096

	dtlsWireRecordHeaderLen    = 13
	dtlsWireHandshakeHeaderLen = 12
	dtlsWireRecordAlert        = 21
	dtlsWireRecordHandshake    = 22

	dtlsWireHandshakeClientHello        = 1
	dtlsWireHandshakeServerHello        = 2
	dtlsWireHandshakeHelloVerifyRequest = 3

	dtlsWireVersion10 uint16 = 0xfeff
	dtlsWireVersion12 uint16 = 0xfefd
	dtlsWireVersion13 uint16 = 0xfefc
)

var dtlsWireCipherSuites = []uint16{
	0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
	0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	0x0039, // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
	0x0033, // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
	0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
	0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
	0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
	0x00ff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
}

type dtlsWireParsedDatagram struct {
	hasHelloVerify bool
	cookie         []byte

	hasServerHello bool
	serverVersion  uint16

	hasAlert         bool
	alertLevel       uint8
	alertDescription uint8
}

// DTLSWireProbe implements "dtls.wire_probe" for defensive DTLS 1.0 protocol
// negotiation posture inspection over UDP. It sends a well-formed DTLS 1.0
// ClientHello, completes at most one HelloVerifyRequest cookie round-trip, and
// reports whether the server negotiated DTLS 1.0, another version, or an alert.
func DTLSWireProbe(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("dtls.wire_probe context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "udp" || target.Port == 0 {
		return nil, fmt.Errorf("dtls.wire_probe requires an explicit UDP target and nonzero port")
	}
	if len(args) > 1 {
		return nil, fmt.Errorf("dtls.wire_probe accepts at most one options table")
	}
	if len(args) == 1 && args[0] != nil {
		if _, ok := args[0].(map[string]any); !ok {
			return nil, fmt.Errorf("dtls.wire_probe options must be a map")
		}
	}

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(target.Port)))

	dialer := &net.Dialer{Timeout: dtlsWireDialTimeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dtls.wire_probe dial UDP: %w", err)
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// RFC 6347 §4.2.1 requires the cookie retry to use the original random.
	var clientRandom [32]byte
	binary.BigEndian.PutUint32(clientRandom[:4], uint32(time.Now().Unix()))
	if _, err := rand.Read(clientRandom[4:]); err != nil {
		return nil, fmt.Errorf("dtls.wire_probe generate random: %w", err)
	}
	initialHello, err := dtlsWireBuildClientHello(0, 0, clientRandom, nil)
	if err != nil {
		return nil, err
	}

	if err := conn.SetWriteDeadline(dtlsWireDeadline(ctx, dtlsWireDialTimeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(initialHello); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return dtlsWireResult(false, false, 0, false, false, 0), nil
	}

	datagram, timedOut, err := dtlsWireReadDatagram(ctx, conn)
	if err != nil {
		return nil, err
	}
	if timedOut {
		return dtlsWireResult(false, false, 0, false, false, 0), nil
	}

	parsed := dtlsWireParseDatagram(datagram)
	cookieVerified := false

	if parsed.hasHelloVerify && !parsed.hasServerHello && !parsed.hasAlert {
		retryHello, err := dtlsWireBuildClientHello(1, 1, clientRandom, parsed.cookie)
		if err != nil {
			return nil, err
		}
		if err := conn.SetWriteDeadline(dtlsWireDeadline(ctx, dtlsWireDialTimeout)); err != nil {
			return nil, err
		}
		if _, err := conn.Write(retryHello); err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, context.Canceled
			}
			return dtlsWireResult(false, false, 0, false, false, 0), nil
		}

		datagram, timedOut, err = dtlsWireReadDatagram(ctx, conn)
		if err != nil {
			return nil, err
		}
		if timedOut {
			return dtlsWireResult(false, false, 0, false, false, 0), nil
		}

		parsed = dtlsWireParseDatagram(datagram)
		if parsed.hasServerHello || parsed.hasAlert {
			cookieVerified = true
		}
	}

	if parsed.hasServerHello {
		accepted := parsed.serverVersion == dtlsWireVersion10
		return dtlsWireResult(true, accepted, parsed.serverVersion, cookieVerified, false, 0), nil
	}
	if parsed.hasAlert {
		return dtlsWireResult(true, false, 0, cookieVerified, true, parsed.alertDescription), nil
	}
	return dtlsWireResult(false, false, 0, false, false, 0), nil
}

func dtlsWireResult(complete, accepted bool, version uint16, cookieVerified, alertReceived bool, alertDesc uint8) map[string]any {
	versionName := ""
	if version != 0 {
		versionName = dtlsWireVersionName(version)
	}
	return map[string]any{
		"complete":          complete,
		"accepted":          accepted,
		"protocol_version":  versionName,
		"protocol_code":     int64(version),
		"cookie_verified":   cookieVerified,
		"alert_received":    alertReceived,
		"alert_description": int64(alertDesc),
	}
}

func dtlsWireVersionName(code uint16) string {
	switch code {
	case dtlsWireVersion10:
		return "DTLS 1.0"
	case dtlsWireVersion12:
		return "DTLS 1.2"
	case dtlsWireVersion13:
		return "DTLS 1.3"
	case 0x0100:
		return "DTLS 1.0 (OpenSSL 0.9.8)"
	default:
		return fmt.Sprintf("0x%04x", code)
	}
}

func dtlsWireDeadline(ctx context.Context, d time.Duration) time.Time {
	target := time.Now().Add(d)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(target) {
		return ctxDeadline
	}
	return target
}

func dtlsWireReadDatagram(ctx context.Context, conn net.Conn) ([]byte, bool, error) {
	if err := conn.SetReadDeadline(dtlsWireDeadline(ctx, dtlsWireReadTimeout)); err != nil {
		return nil, false, err
	}
	buf := make([]byte, dtlsWireMaxDatagramBytes)
	n, err := conn.Read(buf)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, false, context.Canceled
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, true, nil
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, true, nil
		}
		// Treat ICMP port unreachable or similar UDP read failure as incomplete probe.
		return nil, true, nil
	}
	return buf[:n], false, nil
}

func dtlsWireBuildClientHello(recordSeq uint64, msgSeq uint16, clientRandom [32]byte, cookie []byte) ([]byte, error) {
	if len(cookie) > 255 {
		return nil, fmt.Errorf("dtls.wire_probe cookie exceeds 255 bytes")
	}

	// Extensions: supported_groups (secp256r1, secp384r1) + ec_point_formats (uncompressed).
	extensions := []byte{
		0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18,
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
	}

	cipherSuitesLen := len(dtlsWireCipherSuites) * 2
	bodyLen := 2 + 32 + 1 + 1 + len(cookie) + 2 + cipherSuitesLen + 2 + 2 + len(extensions)
	handshakeLen := dtlsWireHandshakeHeaderLen + bodyLen
	totalLen := dtlsWireRecordHeaderLen + handshakeLen

	pkt := make([]byte, totalLen)

	// DTLSPlaintext record header (RFC 4347 §4.1).
	pkt[0] = dtlsWireRecordHandshake
	binary.BigEndian.PutUint16(pkt[1:3], dtlsWireVersion10)
	binary.BigEndian.PutUint16(pkt[3:5], 0) // epoch = 0
	// 48-bit sequence number (big-endian).
	pkt[5] = byte(recordSeq >> 40)
	pkt[6] = byte(recordSeq >> 32)
	pkt[7] = byte(recordSeq >> 24)
	pkt[8] = byte(recordSeq >> 16)
	pkt[9] = byte(recordSeq >> 8)
	pkt[10] = byte(recordSeq)
	binary.BigEndian.PutUint16(pkt[11:13], uint16(handshakeLen))

	// DTLS Handshake header (RFC 4347 §4.2.2).
	off := dtlsWireRecordHeaderLen
	pkt[off] = dtlsWireHandshakeClientHello
	pkt[off+1] = byte(bodyLen >> 16)
	pkt[off+2] = byte(bodyLen >> 8)
	pkt[off+3] = byte(bodyLen)
	binary.BigEndian.PutUint16(pkt[off+4:off+6], msgSeq)
	// fragment_offset = 0
	pkt[off+6], pkt[off+7], pkt[off+8] = 0, 0, 0
	// fragment_length = bodyLen
	pkt[off+9] = byte(bodyLen >> 16)
	pkt[off+10] = byte(bodyLen >> 8)
	pkt[off+11] = byte(bodyLen)
	off += dtlsWireHandshakeHeaderLen

	// ClientHello body (RFC 4347 §4.2).
	binary.BigEndian.PutUint16(pkt[off:off+2], dtlsWireVersion10)
	off += 2
	copy(pkt[off:off+32], clientRandom[:])
	off += 32
	pkt[off] = 0 // session_id length = 0
	off++
	pkt[off] = byte(len(cookie))
	off++
	copy(pkt[off:off+len(cookie)], cookie)
	off += len(cookie)

	binary.BigEndian.PutUint16(pkt[off:off+2], uint16(cipherSuitesLen))
	off += 2
	for _, cs := range dtlsWireCipherSuites {
		binary.BigEndian.PutUint16(pkt[off:off+2], cs)
		off += 2
	}

	pkt[off] = 1   // compression_methods length
	pkt[off+1] = 0 // null compression
	off += 2

	binary.BigEndian.PutUint16(pkt[off:off+2], uint16(len(extensions)))
	off += 2
	copy(pkt[off:], extensions)

	return pkt, nil
}

func dtlsWireParseDatagram(data []byte) dtlsWireParsedDatagram {
	var out dtlsWireParsedDatagram
	off := 0
	for off+dtlsWireRecordHeaderLen <= len(data) {
		contentType := data[off]
		recLen := int(binary.BigEndian.Uint16(data[off+11 : off+13]))
		recStart := off + dtlsWireRecordHeaderLen
		recEnd := recStart + recLen
		if recEnd > len(data) {
			break
		}
		fragment := data[recStart:recEnd]
		off = recEnd

		switch contentType {
		case dtlsWireRecordAlert:
			if len(fragment) >= 2 && !out.hasAlert {
				out.hasAlert = true
				out.alertLevel = fragment[0]
				out.alertDescription = fragment[1]
			}
		case dtlsWireRecordHandshake:
			if len(fragment) < dtlsWireHandshakeHeaderLen {
				continue
			}
			msgType := fragment[0]
			fragOffset := uint32(fragment[6])<<16 | uint32(fragment[7])<<8 | uint32(fragment[8])
			fragLen := int(uint32(fragment[9])<<16 | uint32(fragment[10])<<8 | uint32(fragment[11]))
			if fragOffset != 0 || dtlsWireHandshakeHeaderLen+fragLen > len(fragment) {
				continue
			}
			body := fragment[dtlsWireHandshakeHeaderLen : dtlsWireHandshakeHeaderLen+fragLen]

			switch msgType {
			case dtlsWireHandshakeHelloVerifyRequest:
				if len(body) >= 3 && !out.hasHelloVerify {
					cookieLen := int(body[2])
					if len(body) >= 3+cookieLen {
						out.hasHelloVerify = true
						out.cookie = append([]byte(nil), body[3:3+cookieLen]...)
					}
				}
			case dtlsWireHandshakeServerHello:
				if len(body) >= 2 && !out.hasServerHello {
					out.hasServerHello = true
					out.serverVersion = binary.BigEndian.Uint16(body[0:2])
				}
			}
		}
	}
	return out
}

// --- IPsec IKEv1 Main Mode posture probe ---

const (
	ipsecIKEDialTimeout      = 4 * time.Second
	ipsecIKEReadTimeout      = 4 * time.Second
	ipsecIKEMaxDatagramBytes = 4096
	ipsecIKEHeaderLen        = 28
	ipsecIKEMaxPayloads      = 32

	ipsecIKEVersion10 byte = 0x10

	ipsecIKEExchangeMainMode byte = 2
	ipsecIKEExchangeInfo     byte = 5

	ipsecIKEPayloadNone     byte = 0
	ipsecIKEPayloadSA       byte = 1
	ipsecIKEPayloadNotifyV1 byte = 11
	ipsecIKEPayloadNotifyV2 byte = 41

	ipsecIKEDOIIPsec          uint32 = 1
	ipsecIKESituationIdentity uint32 = 1
	ipsecIKEProtoISAKMP       byte   = 1
	ipsecIKETransformKeyIKE   byte   = 1

	ipsecIKEAttrEncr         uint16 = 1
	ipsecIKEAttrHash         uint16 = 2
	ipsecIKEAttrAuth         uint16 = 3
	ipsecIKEAttrDHGroup      uint16 = 4
	ipsecIKEAttrLifeType     uint16 = 11
	ipsecIKEAttrLifeDuration uint16 = 12
	ipsecIKEAttrKeyLength    uint16 = 14

	ipsecIKEEncrDES    uint16 = 1
	ipsecIKEEncr3DES   uint16 = 5
	ipsecIKEEncrAES    uint16 = 7
	ipsecIKEHashMD5    uint16 = 1
	ipsecIKEHashSHA1   uint16 = 2
	ipsecIKEAuthPSK    uint16 = 1
	ipsecIKELifeSecs   uint16 = 1
	ipsecIKELife28800  uint16 = 28800
	ipsecIKEAES128Bits uint16 = 128
)

type ipsecIKEOptions struct {
	encrID  uint16
	dhGroup uint16
	hashID  uint16
}

type ipsecIKEParsedSA struct {
	valid           bool
	selectedEncrID  int64
	selectedDHGroup int64
	selectedHashID  int64
}

// IPsecIKEProbe implements "ipsec.ike_probe" for defensive RFC 2408/2409 IKEv1
// Main Mode proposal posture inspection over UDP. It sends one IKEv1 Main Mode
// SA proposal with the requested encryption algorithm and DH group, validates
// the responder's Initiator Cookie and ISAKMP version, and parses either the
// accepted SA attributes or any returned Notify payload.
func IPsecIKEProbe(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("ipsec.ike_probe context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "udp" || target.Port == 0 {
		return nil, fmt.Errorf("ipsec.ike_probe requires an explicit UDP target and nonzero port")
	}
	opts, err := ipsecIKEParseOpts(args)
	if err != nil {
		return nil, err
	}

	var initCookie [8]byte
	if _, err := rand.Read(initCookie[:]); err != nil {
		return nil, fmt.Errorf("ipsec.ike_probe generate initiator cookie: %w", err)
	}
	if bytes.Equal(initCookie[:], make([]byte, 8)) {
		initCookie[0] = 1
	}

	reqPkt := ipsecIKEBuildMainModeSA(initCookie, opts)

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(target.Port)))

	dialer := &net.Dialer{Timeout: ipsecIKEDialTimeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("ipsec.ike_probe dial UDP: %w", err)
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	deadline := ipsecIKEDeadline(ctx, ipsecIKEReadTimeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if _, err := conn.Write(reqPkt); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return ipsecIKEEmptyResult(), nil
	}

	buf := make([]byte, ipsecIKEMaxDatagramBytes)
	n, err := conn.Read(buf)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return ipsecIKEEmptyResult(), nil
	}

	return ipsecIKEParseResponse(buf[:n], initCookie), nil
}

func ipsecIKEEmptyResult() map[string]any {
	return map[string]any{
		"complete":          false,
		"ikev1_accepted":    false,
		"major_version":     int64(0),
		"exchange_type":     int64(0),
		"selected_encr_id":  int64(0),
		"selected_dh_group": int64(0),
		"selected_hash_id":  int64(0),
		"notify_type":       int64(0),
	}
}

func ipsecIKEDeadline(ctx context.Context, d time.Duration) time.Time {
	target := time.Now().Add(d)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(target) {
		return ctxDeadline
	}
	return target
}

func ipsecIKEParseOpts(args []any) (ipsecIKEOptions, error) {
	opts := ipsecIKEOptions{
		encrID:  ipsecIKEEncrAES,
		dhGroup: 14,
		hashID:  ipsecIKEHashSHA1,
	}
	if len(args) == 0 || (len(args) == 1 && args[0] == nil) {
		return opts, nil
	}
	if len(args) > 1 {
		return opts, fmt.Errorf("ipsec.ike_probe accepts at most one options table")
	}
	rawMap, ok := args[0].(map[string]any)
	if !ok {
		return opts, fmt.Errorf("ipsec.ike_probe options must be a map")
	}

	if rawEncr, exists := rawMap["encr"]; exists && rawEncr != nil {
		encrStr, ok := rawEncr.(string)
		if !ok {
			return opts, fmt.Errorf("ipsec.ike_probe encr must be a string")
		}
		switch strings.ToLower(strings.TrimSpace(encrStr)) {
		case "des":
			opts.encrID = ipsecIKEEncrDES
		case "3des":
			opts.encrID = ipsecIKEEncr3DES
		case "aes128":
			opts.encrID = ipsecIKEEncrAES
		default:
			return opts, fmt.Errorf("ipsec.ike_probe unsupported encr %q (allowed: des, 3des, aes128)", encrStr)
		}
	}

	if rawDH, exists := rawMap["dh_group"]; exists && rawDH != nil {
		dhVal, ok := ipsecIKEToInt64(rawDH)
		if !ok {
			return opts, fmt.Errorf("ipsec.ike_probe dh_group must be an integer")
		}
		switch dhVal {
		case 1, 2, 14:
			opts.dhGroup = uint16(dhVal)
		default:
			return opts, fmt.Errorf("ipsec.ike_probe unsupported dh_group %d (allowed: 1, 2, 14)", dhVal)
		}
	}

	if rawHash, exists := rawMap["hash"]; exists && rawHash != nil {
		switch v := rawHash.(type) {
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "md5":
				opts.hashID = ipsecIKEHashMD5
			case "sha1":
				opts.hashID = ipsecIKEHashSHA1
			default:
				return opts, fmt.Errorf("ipsec.ike_probe unsupported hash %q (allowed: md5, sha1)", v)
			}
		default:
			hv, ok := ipsecIKEToInt64(rawHash)
			if !ok || (hv != int64(ipsecIKEHashMD5) && hv != int64(ipsecIKEHashSHA1)) {
				return opts, fmt.Errorf("ipsec.ike_probe unsupported hash value (allowed: 1, 2)")
			}
			opts.hashID = uint16(hv)
		}
	}

	return opts, nil
}

func ipsecIKEToInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func ipsecIKEAppendTVAttr(dst []byte, attrType, attrVal uint16) []byte {
	var attr [4]byte
	binary.BigEndian.PutUint16(attr[0:2], 0x8000|(attrType&0x7fff))
	binary.BigEndian.PutUint16(attr[2:4], attrVal)
	return append(dst, attr[:]...)
}

func ipsecIKEBuildMainModeSA(initCookie [8]byte, opts ipsecIKEOptions) []byte {
	// Transform attributes (RFC 2409 Appendix A, RFC 3602 §4).
	attrs := make([]byte, 0, 28)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrEncr, opts.encrID)
	if opts.encrID == ipsecIKEEncrAES {
		attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrKeyLength, ipsecIKEAES128Bits)
	}
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrHash, opts.hashID)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrAuth, ipsecIKEAuthPSK)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrDHGroup, opts.dhGroup)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrLifeType, ipsecIKELifeSecs)
	attrs = ipsecIKEAppendTVAttr(attrs, ipsecIKEAttrLifeDuration, ipsecIKELife28800)

	// Transform Payload (8-byte header + attributes).
	transformLen := 8 + len(attrs)
	transform := make([]byte, transformLen)
	transform[0] = ipsecIKEPayloadNone // Next Payload = 0 (last transform)
	transform[1] = 0
	binary.BigEndian.PutUint16(transform[2:4], uint16(transformLen))
	transform[4] = 1                       // Transform # = 1
	transform[5] = ipsecIKETransformKeyIKE // Transform-Id = KEY_IKE (1)
	transform[6], transform[7] = 0, 0      // Reserved2
	copy(transform[8:], attrs)

	// Proposal Payload (8-byte header + 0-byte SPI + transform).
	proposalLen := 8 + len(transform)
	proposal := make([]byte, proposalLen)
	proposal[0] = ipsecIKEPayloadNone // Next Payload = 0 (last proposal)
	proposal[1] = 0
	binary.BigEndian.PutUint16(proposal[2:4], uint16(proposalLen))
	proposal[4] = 1                   // Proposal # = 1
	proposal[5] = ipsecIKEProtoISAKMP // Protocol-Id = ISAKMP (1)
	proposal[6] = 0                   // SPI Size = 0
	proposal[7] = 1                   // # of Transforms = 1
	copy(proposal[8:], transform)

	// SA Payload (4-byte generic header + 4-byte DOI + 4-byte Situation + proposal).
	saLen := 12 + len(proposal)
	sa := make([]byte, saLen)
	sa[0] = ipsecIKEPayloadNone // Next Payload = 0
	sa[1] = 0
	binary.BigEndian.PutUint16(sa[2:4], uint16(saLen))
	binary.BigEndian.PutUint32(sa[4:8], ipsecIKEDOIIPsec)
	binary.BigEndian.PutUint32(sa[8:12], ipsecIKESituationIdentity)
	copy(sa[12:], proposal)

	// ISAKMP Header (28 bytes, RFC 2408 §3.1).
	totalLen := ipsecIKEHeaderLen + len(sa)
	pkt := make([]byte, totalLen)
	copy(pkt[0:8], initCookie[:])
	// Responder cookie bytes 8..15 remain zero.
	pkt[16] = ipsecIKEPayloadSA
	pkt[17] = ipsecIKEVersion10
	pkt[18] = ipsecIKEExchangeMainMode
	pkt[19] = 0 // Flags
	// Message ID bytes 20..23 remain zero.
	binary.BigEndian.PutUint32(pkt[24:28], uint32(totalLen))
	copy(pkt[ipsecIKEHeaderLen:], sa)

	return pkt
}

func ipsecIKEParseResponse(data []byte, expectedInitCookie [8]byte) map[string]any {
	res := ipsecIKEEmptyResult()
	if len(data) < ipsecIKEHeaderLen {
		return res
	}
	if !bytes.Equal(data[0:8], expectedInitCookie[:]) {
		return res
	}

	nextPayload := data[16]
	version := data[17]
	majorVersion := int64(version >> 4)
	exchangeType := int64(data[18])
	msgLen := binary.BigEndian.Uint32(data[24:28])
	if msgLen < ipsecIKEHeaderLen || int(msgLen) > len(data) {
		return res
	}

	res["complete"] = true
	res["major_version"] = majorVersion
	res["exchange_type"] = exchangeType

	var saParsed ipsecIKEParsedSA
	var notifyType int64

	off := ipsecIKEHeaderLen
	end := int(msgLen)
	curType := nextPayload
	for count := 0; curType != ipsecIKEPayloadNone && off+4 <= end && count < ipsecIKEMaxPayloads; count++ {
		next := data[off]
		pLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if pLen < 4 || off+pLen > end {
			break
		}
		body := data[off+4 : off+pLen]

		switch {
		case version == ipsecIKEVersion10 && curType == ipsecIKEPayloadSA && exchangeType == int64(ipsecIKEExchangeMainMode):
			if !saParsed.valid {
				saParsed = ipsecIKEParseSA(body)
			}
		case version == ipsecIKEVersion10 && curType == ipsecIKEPayloadNotifyV1:
			// RFC 2408 §3.14: DOI (4), Protocol-Id (1), SPI Size (1), Notify Message Type (2).
			if len(body) >= 8 && notifyType == 0 {
				notifyType = int64(binary.BigEndian.Uint16(body[6:8]))
			}
		case majorVersion == 2 && curType == ipsecIKEPayloadNotifyV2:
			// RFC 7296 §3.10: Protocol ID (1), SPI Size (1), Notify Message Type (2).
			if len(body) >= 4 && notifyType == 0 {
				notifyType = int64(binary.BigEndian.Uint16(body[2:4]))
			}
		}

		off += pLen
		curType = next
	}

	if version == ipsecIKEVersion10 && exchangeType == int64(ipsecIKEExchangeMainMode) && saParsed.valid {
		res["ikev1_accepted"] = true
		res["selected_encr_id"] = saParsed.selectedEncrID
		res["selected_dh_group"] = saParsed.selectedDHGroup
		res["selected_hash_id"] = saParsed.selectedHashID
	}
	res["notify_type"] = notifyType

	return res
}

func ipsecIKEParseSA(saBody []byte) ipsecIKEParsedSA {
	// IPsec DOI (4 bytes) + Situation (4 bytes) + at least one Proposal (8+ bytes).
	if len(saBody) < 8 {
		return ipsecIKEParsedSA{}
	}
	doi := binary.BigEndian.Uint32(saBody[0:4])
	if doi != ipsecIKEDOIIPsec {
		return ipsecIKEParsedSA{}
	}

	propOff := 8
	for propCount := 0; propOff+8 <= len(saBody) && propCount < ipsecIKEMaxPayloads; propCount++ {
		propNext := saBody[propOff]
		propLen := int(binary.BigEndian.Uint16(saBody[propOff+2 : propOff+4]))
		if propLen < 8 || propOff+propLen > len(saBody) {
			break
		}
		protoID := saBody[propOff+5]
		spiSize := int(saBody[propOff+6])
		numTransforms := int(saBody[propOff+7])

		transStart := propOff + 8 + spiSize
		propEnd := propOff + propLen
		if protoID == ipsecIKEProtoISAKMP && numTransforms > 0 && transStart <= propEnd {
			transOff := transStart
			for tCount := 0; tCount < numTransforms && transOff+8 <= propEnd && tCount < ipsecIKEMaxPayloads; tCount++ {
				transNext := saBody[transOff]
				transLen := int(binary.BigEndian.Uint16(saBody[transOff+2 : transOff+4]))
				if transLen < 8 || transOff+transLen > propEnd {
					break
				}
				transID := saBody[transOff+5]
				if transID == ipsecIKETransformKeyIKE {
					attrs := saBody[transOff+8 : transOff+transLen]
					parsed := ipsecIKEParseTransformAttrs(attrs)
					if parsed.selectedEncrID > 0 || parsed.selectedDHGroup > 0 {
						parsed.valid = true
						return parsed
					}
				}
				transOff += transLen
				if transNext == ipsecIKEPayloadNone {
					break
				}
			}
		}

		propOff += propLen
		if propNext == ipsecIKEPayloadNone {
			break
		}
	}

	return ipsecIKEParsedSA{}
}

func ipsecIKEParseTransformAttrs(attrs []byte) ipsecIKEParsedSA {
	var parsed ipsecIKEParsedSA
	off := 0
	for off+4 <= len(attrs) {
		afAndType := binary.BigEndian.Uint16(attrs[off : off+2])
		isTV := (afAndType & 0x8000) != 0
		attrType := afAndType & 0x7fff
		valOrLen := binary.BigEndian.Uint16(attrs[off+2 : off+4])

		var val int64
		var hasIntVal bool
		if isTV {
			val = int64(valOrLen)
			hasIntVal = true
			off += 4
		} else {
			attrLen := int(valOrLen)
			if off+4+attrLen > len(attrs) {
				break
			}
			valBytes := attrs[off+4 : off+4+attrLen]
			off += 4 + attrLen
			if attrLen > 0 && attrLen <= 8 {
				var u uint64
				for _, b := range valBytes {
					u = (u << 8) | uint64(b)
				}
				if u <= math.MaxInt64 {
					val = int64(u)
					hasIntVal = true
				}
			}
		}

		if hasIntVal {
			switch attrType {
			case ipsecIKEAttrEncr:
				parsed.selectedEncrID = val
			case ipsecIKEAttrHash:
				parsed.selectedHashID = val
			case ipsecIKEAttrDHGroup:
				parsed.selectedDHGroup = val
			}
		}
	}
	return parsed
}
