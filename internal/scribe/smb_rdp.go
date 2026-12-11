package scribe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

// Capability names for pre-authentication SMBv1 and RDP negotiation probes.
const (
	CapSMBNegotiateV1 = "smb.negotiate_v1"
	CapRDPNegotiate   = "rdp.negotiate"
)

const (
	smb1DialTimeout      = 5 * time.Second
	smb1MaxFrameBytes    = 4096
	smb1CommandNegotiate = byte(0x72)

	rdpNegDialTimeout          = 5 * time.Second
	rdpNegMaxFrameBytes        = 16384
	rdpNegMaxDTSegments        = 4
	rdpNegProtocolRDP          = uint32(0x00000000)
	rdpNegProtocolSSL          = uint32(0x00000001)
	rdpNegProtocolHybrid       = uint32(0x00000002)
	rdpNegProtocolHybridEx     = uint32(0x00000008)
	rdpNegTypeReq              = byte(0x01)
	rdpNegTypeRsp              = byte(0x02)
	rdpNegTypeFailure          = byte(0x03)
	rdpNegModeNonNLA           = "non_nla"
	rdpNegModeLegacyEncryption = "legacy_encryption"

	rdpNegUDClientCore     = uint16(0xC001)
	rdpNegUDClientSecurity = uint16(0xC002)
	rdpNegUDClientNetwork  = uint16(0xC003)
	rdpNegUDServerSecurity = uint16(0x0C02)
)

var (
	smb1MagicV1        = []byte{0xff, 'S', 'M', 'B'}
	smb1MagicV2        = []byte{0xfe, 'S', 'M', 'B'}
	rdpNegGCCOID       = []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
	rdpNegGCCClientKey = []byte("Duca")
	rdpNegGCCServerKey = []byte("McDn")
)

// SMBNegotiateV1 implements "smb.negotiate_v1": sends a single pre-auth
// NetBIOS-framed SMB1 COM_NEGOTIATE (0x72) request offering only the
// "NT LM 0.12" dialect and inspects whether the server accepts SMBv1,
// responds with SMB2/3, or rejects SMBv1.
func SMBNegotiateV1(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("smb.negotiate_v1 takes no arguments")
	}
	addr, err := smb1ValidateTarget(ctx, target)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, smb1DialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := dialCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	if err := smb1WriteAll(conn, smb1BuildNegotiatePacket()); err != nil {
		return nil, err
	}

	payload, ok := smb1ReadFrame(conn)
	if !ok {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return smb1IncompleteResult(), nil
	}
	return smb1ParseNegotiateReply(payload), nil
}

func smb1ValidateTarget(ctx context.Context, target sdk.Target) (string, error) {
	if ctx == nil {
		return "", fmt.Errorf("smb.negotiate_v1 context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := target.Validate(); err != nil {
		return "", err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS {
		return "", fmt.Errorf("smb.negotiate_v1 requires an explicit non-TLS TCP endpoint")
	}
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(int(target.Port))), nil
}

func smb1IncompleteResult() map[string]any {
	return map[string]any{
		"complete":      false,
		"smb1_accepted": false,
		"smb2_only":     false,
		"dialect_index": int64(-1),
	}
}

func smb1BuildNegotiatePacket() []byte {
	const dialect = "\x02NT LM 0.12\x00"
	// 32-byte SMB1 header + 1-byte WordCount + 2-byte ByteCount + dialect bytes.
	smbLen := 32 + 1 + 2 + len(dialect)
	pkt := make([]byte, 4+smbLen)

	// NetBIOS Session Service header: type 0x00 + 24-bit big-endian payload length.
	binary.BigEndian.PutUint32(pkt[0:4], uint32(smbLen))

	// SMB1 header.
	copy(pkt[4:8], smb1MagicV1)
	pkt[8] = smb1CommandNegotiate
	// Status [9:13] = 0
	pkt[13] = 0x18 // Flags: case-insensitive + canonicalized paths
	// Flags2: Unicode (0x8000) | NT Status (0x4000) | Extended Security (0x0800) | Long Names (0x0001)
	binary.LittleEndian.PutUint16(pkt[14:16], 0xC801)
	// PIDHigh [16:18], Signature [18:26], Reserved [26:28], TID [28:30] = 0
	binary.LittleEndian.PutUint16(pkt[30:32], 0x0001) // PIDLow
	// UID [32:34], MID [34:36] = 0

	// Parameters (WordCount = 0) and Data (ByteCount + dialect).
	pkt[36] = 0x00
	binary.LittleEndian.PutUint16(pkt[37:39], uint16(len(dialect)))
	copy(pkt[39:], dialect)
	return pkt
}

func smb1WriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func smb1ReadFrame(r io.Reader) ([]byte, bool) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false
	}
	if hdr[0] != 0x00 {
		return nil, false
	}
	frameLen := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if frameLen < 4 || frameLen > smb1MaxFrameBytes {
		return nil, false
	}
	payload := make([]byte, frameLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, false
	}
	return payload, true
}

func smb1ParseNegotiateReply(payload []byte) map[string]any {
	if len(payload) >= 4 && bytes.Equal(payload[:4], smb1MagicV2) {
		return map[string]any{
			"complete":      true,
			"smb1_accepted": false,
			"smb2_only":     true,
			"dialect_index": int64(-1),
		}
	}
	if len(payload) < 33 || !bytes.Equal(payload[:4], smb1MagicV1) {
		return smb1IncompleteResult()
	}
	if payload[4] != smb1CommandNegotiate {
		return smb1IncompleteResult()
	}

	status := binary.LittleEndian.Uint32(payload[5:9])
	wordCount := int(payload[32])
	if len(payload) < 33+wordCount*2 {
		return smb1IncompleteResult()
	}

	if status != 0 {
		dialectIdx := int64(-1)
		if wordCount >= 1 {
			dialectIdx = int64(binary.LittleEndian.Uint16(payload[33:35]))
		}
		return map[string]any{
			"complete":      true,
			"smb1_accepted": false,
			"smb2_only":     false,
			"dialect_index": dialectIdx,
		}
	}

	if wordCount < 1 {
		return smb1IncompleteResult()
	}
	dialectIdx := binary.LittleEndian.Uint16(payload[33:35])
	if dialectIdx == 0 {
		return map[string]any{
			"complete":      true,
			"smb1_accepted": true,
			"smb2_only":     false,
			"dialect_index": int64(dialectIdx),
		}
	}
	return map[string]any{
		"complete":      true,
		"smb1_accepted": false,
		"smb2_only":     false,
		"dialect_index": int64(dialectIdx),
	}
}

// RDPNegotiate implements "rdp.negotiate": sends a pre-auth TPKT/X.224
// Connection Request carrying RDP_NEG_REQ to determine whether NLA/CredSSP
// is enforced ("non_nla" mode) or, when Standard RDP Security is accepted in
// "legacy_encryption" mode, performs a single MCS Connect-Initial / GCC
// Conference Create exchange to inspect Server Security Data (0x0c02).
func RDPNegotiate(ctx context.Context, target sdk.Target, args []any) (any, error) {
	mode, err := rdpNegParseMode(args)
	if err != nil {
		return nil, err
	}
	addr, err := rdpNegValidateTarget(ctx, target)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, rdpNegDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := dialCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	requestedProto := rdpNegProtocolSSL
	if mode == rdpNegModeLegacyEncryption {
		requestedProto = rdpNegProtocolRDP
	}
	if err := smb1WriteAll(conn, rdpNegBuildConnectionRequest(requestedProto)); err != nil {
		return nil, err
	}

	ccPkt, ok := rdpNegReadTPKT(conn, rdpNegMaxFrameBytes)
	if !ok {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return rdpNegIncompleteResult(), nil
	}

	selectedProto, failureCode, hasNegRsp, nlaOptional, ok := rdpNegParseConnectionConfirm(ccPkt)
	if !ok {
		return rdpNegIncompleteResult(), nil
	}

	result := map[string]any{
		"complete":           true,
		"nla_optional":       nlaOptional,
		"selected_protocol":  selectedProto,
		"failure_code":       failureCode,
		"has_neg_rsp":        hasNegRsp,
		"legacy_rdp_checked": false,
		"encryption_method":  int64(0),
		"encryption_level":   int64(0),
		"encryption_label":   "",
	}

	if mode == rdpNegModeLegacyEncryption && selectedProto == int64(rdpNegProtocolRDP) {
		if err := smb1WriteAll(conn, rdpNegBuildMCSConnectInitial()); err == nil {
			if mcsResp, mcsOK := rdpNegReadMCSConnectResponse(conn); mcsOK {
				if gccData, udOK := rdpNegExtractMCSUserData(mcsResp); udOK {
					if method, level, secOK := rdpNegParseGCCServerSecurity(gccData); secOK {
						result["legacy_rdp_checked"] = true
						result["encryption_method"] = int64(method)
						result["encryption_level"] = int64(level)
						result["encryption_label"] = rdpNegEncryptionLabel(level)
					}
				}
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	return result, nil
}

func rdpNegValidateTarget(ctx context.Context, target sdk.Target) (string, error) {
	if ctx == nil {
		return "", fmt.Errorf("rdp.negotiate context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := target.Validate(); err != nil {
		return "", err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS {
		return "", fmt.Errorf("rdp.negotiate requires an explicit non-TLS TCP endpoint")
	}
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(int(target.Port))), nil
}

func rdpNegParseMode(args []any) (string, error) {
	if len(args) > 1 {
		return "", fmt.Errorf("rdp.negotiate accepts at most one options map")
	}
	if len(args) == 0 || args[0] == nil {
		return rdpNegModeNonNLA, nil
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("rdp.negotiate options must be a map")
	}
	rawMode, exists := opts["mode"]
	if !exists || rawMode == nil {
		return rdpNegModeNonNLA, nil
	}
	mode, ok := rawMode.(string)
	if !ok {
		return "", fmt.Errorf("rdp.negotiate mode must be a string")
	}
	switch mode {
	case "", rdpNegModeNonNLA:
		return rdpNegModeNonNLA, nil
	case rdpNegModeLegacyEncryption:
		return rdpNegModeLegacyEncryption, nil
	default:
		return "", fmt.Errorf("rdp.negotiate unsupported mode %q", mode)
	}
}

func rdpNegIncompleteResult() map[string]any {
	return map[string]any{
		"complete":           false,
		"nla_optional":       false,
		"selected_protocol":  int64(-1),
		"failure_code":       int64(0),
		"has_neg_rsp":        false,
		"legacy_rdp_checked": false,
		"encryption_method":  int64(0),
		"encryption_level":   int64(0),
		"encryption_label":   "",
	}
}

func rdpNegBuildConnectionRequest(requestedProtocols uint32) []byte {
	// TPKT (4) + X.224 CR fixed header (7) + RDP_NEG_REQ (8) = 19 bytes.
	pkt := make([]byte, 19)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))

	// X.224 Connection Request TPDU (LI=14 covers 6 header bytes + 8-byte RDP_NEG_REQ).
	pkt[4] = 0x0e
	pkt[5] = 0xe0
	// DST-REF [6:8] = 0, SRC-REF [8:10] = 0, CLASS [10] = 0

	// RDP_NEG_REQ (MS-RDPBCGR 2.2.1.1.1).
	pkt[11] = rdpNegTypeReq
	pkt[12] = 0x00
	binary.LittleEndian.PutUint16(pkt[13:15], 8)
	binary.LittleEndian.PutUint32(pkt[15:19], requestedProtocols)
	return pkt
}

func rdpNegReadTPKT(r io.Reader, maxLen int) ([]byte, bool) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		return nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < 7 || totalLen > maxLen {
		return nil, false
	}
	pkt := make([]byte, totalLen)
	copy(pkt[0:4], hdr[:])
	if _, err := io.ReadFull(r, pkt[4:]); err != nil {
		return nil, false
	}
	return pkt, true
}

func rdpNegParseConnectionConfirm(pkt []byte) (int64, int64, bool, bool, bool) {
	if len(pkt) < 11 {
		return -1, 0, false, false, false
	}
	tpdu := pkt[4:]
	li := int(tpdu[0])
	if tpdu[1]&0xF0 != 0xD0 || li < 6 || 1+li > len(tpdu) {
		return -1, 0, false, false, false
	}

	var negData []byte
	if 1+li == len(tpdu) {
		negData = tpdu[7 : 1+li]
	} else {
		negData = tpdu[1+li:]
	}
	if len(negData) == 0 {
		// Classic X.224 Connection Confirm without RDP_NEG_* implies PROTOCOL_RDP (0).
		return int64(rdpNegProtocolRDP), 0, false, true, true
	}
	if len(negData) < 8 {
		return -1, 0, false, false, false
	}
	negType := negData[0]
	negLen := binary.LittleEndian.Uint16(negData[2:4])
	if negLen != 8 {
		return -1, 0, false, false, false
	}

	switch negType {
	case rdpNegTypeRsp:
		selected := binary.LittleEndian.Uint32(negData[4:8])
		nlaOptional := selected == rdpNegProtocolRDP || selected == rdpNegProtocolSSL
		return int64(selected), 0, true, nlaOptional, true
	case rdpNegTypeFailure:
		failCode := binary.LittleEndian.Uint32(negData[4:8])
		return -1, int64(failCode), false, false, true
	default:
		return -1, 0, false, false, false
	}
}

func rdpNegBuildMCSConnectInitial() []byte {
	// Client Core Data (CS_CORE 0xC001, 216 bytes, MS-RDPBCGR 2.2.1.3.2).
	csCore := make([]byte, 216)
	binary.LittleEndian.PutUint16(csCore[0:2], rdpNegUDClientCore)
	binary.LittleEndian.PutUint16(csCore[2:4], uint16(len(csCore)))
	binary.LittleEndian.PutUint32(csCore[4:8], 0x00080004) // RDP 5.0+
	binary.LittleEndian.PutUint16(csCore[8:10], 800)       // desktopWidth
	binary.LittleEndian.PutUint16(csCore[10:12], 600)      // desktopHeight
	binary.LittleEndian.PutUint16(csCore[12:14], 0xCA01)   // colorDepth (8 bpp)
	binary.LittleEndian.PutUint16(csCore[14:16], 0xAA03)   // SASSequence
	binary.LittleEndian.PutUint32(csCore[16:20], 0x0409)   // keyboardLayout (US)
	binary.LittleEndian.PutUint32(csCore[20:24], 2600)     // clientBuild
	// clientName (UTF-16LE "sirius", null-padded to 32 bytes at [24:56]).
	for i, ch := range "sirius" {
		binary.LittleEndian.PutUint16(csCore[24+i*2:26+i*2], uint16(ch))
	}
	binary.LittleEndian.PutUint32(csCore[56:60], 4)        // keyboardType
	binary.LittleEndian.PutUint32(csCore[60:64], 0)        // keyboardSubType
	binary.LittleEndian.PutUint32(csCore[64:68], 12)       // keyboardFunctionKey
	binary.LittleEndian.PutUint16(csCore[132:134], 0xCA01) // postBeta2ColorDepth
	binary.LittleEndian.PutUint16(csCore[134:136], 1)      // clientProductId
	binary.LittleEndian.PutUint16(csCore[140:142], 0x0010) // highColorDepth (16 bpp)
	binary.LittleEndian.PutUint16(csCore[142:144], 0x0007) // supportedColorDepths
	binary.LittleEndian.PutUint16(csCore[144:146], 0x0001) // earlyCapabilityFlags
	// serverSelectedProtocol [212:216] = 0 (PROTOCOL_RDP)

	// Client Security Data (CS_SECURITY 0xC002, 12 bytes, MS-RDPBCGR 2.2.1.3.3).
	// Offer 40-bit | 128-bit | 56-bit | FIPS (0x1B) so server selects its configured level.
	csSec := make([]byte, 12)
	binary.LittleEndian.PutUint16(csSec[0:2], rdpNegUDClientSecurity)
	binary.LittleEndian.PutUint16(csSec[2:4], uint16(len(csSec)))
	binary.LittleEndian.PutUint32(csSec[4:8], 0x0000001B)
	binary.LittleEndian.PutUint32(csSec[8:12], 0x00000000)

	// Client Network Data (CS_NET 0xC003, 8 bytes, 0 channels, MS-RDPBCGR 2.2.1.3.4).
	csNet := make([]byte, 8)
	binary.LittleEndian.PutUint16(csNet[0:2], rdpNegUDClientNetwork)
	binary.LittleEndian.PutUint16(csNet[2:4], uint16(len(csNet)))
	binary.LittleEndian.PutUint32(csNet[4:8], 0)

	userData := make([]byte, 0, len(csCore)+len(csSec)+len(csNet))
	userData = append(userData, csCore...)
	userData = append(userData, csSec...)
	userData = append(userData, csNet...)

	// T.124 GCC Conference Create Request PDU (PER aligned).
	gccPDU := make([]byte, 0, 14+len(userData))
	gccPDU = append(gccPDU, 0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00)
	gccPDU = append(gccPDU, rdpNegGCCClientKey...)
	gccPDU = append(gccPDU, rdpNegEncodePERLength(len(userData))...)
	gccPDU = append(gccPDU, userData...)

	gcc := make([]byte, 0, len(rdpNegGCCOID)+2+len(gccPDU))
	gcc = append(gcc, rdpNegGCCOID...)
	gcc = append(gcc, rdpNegEncodePERLength(len(gccPDU))...)
	gcc = append(gcc, gccPDU...)

	// T.125 MCS Connect-Initial (BER Application 101 Constructed: 0x7F 0x65).
	mcsFields := []byte{
		0x04, 0x01, 0x01, // callingDomainSelector
		0x04, 0x01, 0x01, // calledDomainSelector
		0x01, 0x01, 0xff, // upwardFlag = TRUE
		// targetParameters
		0x30, 0x1a,
		0x02, 0x01, 0x22, // maxChannelIds = 34
		0x02, 0x01, 0x02, // maxUserIds = 2
		0x02, 0x01, 0x00, // maxTokenIds = 0
		0x02, 0x01, 0x01, // numPriorities = 1
		0x02, 0x01, 0x00, // minThroughput = 0
		0x02, 0x01, 0x01, // maxHeight = 1
		0x02, 0x03, 0x00, 0xff, 0xff, // maxMCSPDUSize = 65535
		0x02, 0x01, 0x02, // protocolVersion = 2
		// minimumParameters
		0x30, 0x19,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x02, 0x04, 0x20, // maxMCSPDUSize = 1056
		0x02, 0x01, 0x02,
		// maximumParameters
		0x30, 0x20,
		0x02, 0x03, 0x00, 0xff, 0xff, // maxChannelIds = 65535
		0x02, 0x03, 0x00, 0xfc, 0x17, // maxUserIds = 64535
		0x02, 0x03, 0x00, 0xff, 0xff, // maxTokenIds = 65535
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x03, 0x00, 0xff, 0xff, // maxMCSPDUSize = 65535
		0x02, 0x01, 0x02,
	}

	mcsBody := make([]byte, 0, len(mcsFields)+4+len(gcc))
	mcsBody = append(mcsBody, mcsFields...)
	mcsBody = append(mcsBody, 0x04) // OCTET STRING userData
	mcsBody = append(mcsBody, rdpNegEncodeBERLength(len(gcc))...)
	mcsBody = append(mcsBody, gcc...)

	mcs := make([]byte, 0, 5+len(mcsBody))
	mcs = append(mcs, 0x7f, 0x65)
	mcs = append(mcs, rdpNegEncodeBERLength(len(mcsBody))...)
	mcs = append(mcs, mcsBody...)

	// TPKT (4) + X.224 DT (3: 02 f0 80) + MCS Connect-Initial.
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

func rdpNegEncodeBERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func rdpNegEncodePERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{byte(0x80 | ((n >> 8) & 0x3F)), byte(n)}
}

func rdpNegReadMCSConnectResponse(r io.Reader) ([]byte, bool) {
	var assembled []byte
	for range rdpNegMaxDTSegments {
		pkt, ok := rdpNegReadTPKT(r, rdpNegMaxFrameBytes)
		if !ok {
			return nil, false
		}
		tpdu := pkt[4:]
		if len(tpdu) < 3 {
			return nil, false
		}
		li := int(tpdu[0])
		if li < 2 || tpdu[1] != 0xf0 || 1+li > len(tpdu) {
			return nil, false
		}
		eot := tpdu[2]&0x80 != 0
		chunk := tpdu[1+li:]
		if len(assembled)+len(chunk) > rdpNegMaxFrameBytes {
			return nil, false
		}
		assembled = append(assembled, chunk...)
		if eot {
			return assembled, len(assembled) > 0
		}
	}
	return nil, false
}

func rdpNegExtractMCSUserData(mcs []byte) ([]byte, bool) {
	// Expect BER Application 102 Constructed (0x7F 0x66).
	tag, body, _, ok := rdpNegReadBERTLV(mcs)
	if !ok || len(tag) != 2 || tag[0] != 0x7f || tag[1] != 0x66 {
		return nil, false
	}

	// Field 1: result ENUMERATED (0x0A), must be rt-successful (0x00).
	tag, resultVal, rem, ok := rdpNegReadBERTLV(body)
	if !ok || len(tag) != 1 || tag[0] != 0x0a || len(resultVal) != 1 || resultVal[0] != 0x00 {
		return nil, false
	}
	// Field 2: calledConnectId INTEGER (0x02).
	tag, _, rem, ok = rdpNegReadBERTLV(rem)
	if !ok || len(tag) != 1 || tag[0] != 0x02 {
		return nil, false
	}
	// Field 3: domainParameters SEQUENCE (0x30).
	tag, _, rem, ok = rdpNegReadBERTLV(rem)
	if !ok || len(tag) != 1 || tag[0] != 0x30 {
		return nil, false
	}
	// Field 4: userData OCTET STRING (0x04).
	tag, userData, _, ok := rdpNegReadBERTLV(rem)
	if !ok || len(tag) != 1 || tag[0] != 0x04 {
		return nil, false
	}
	return userData, true
}

func rdpNegReadBERTLV(data []byte) ([]byte, []byte, []byte, bool) {
	if len(data) < 2 {
		return nil, nil, nil, false
	}
	tagLen := 1
	if data[0]&0x1f == 0x1f {
		// High-tag-number form (e.g. 0x7F 0x66).
		tagLen = 2
		if len(data) < 3 || data[1]&0x80 != 0 {
			return nil, nil, nil, false
		}
	}
	tag := data[:tagLen]
	rest := data[tagLen:]
	if len(rest) == 0 {
		return nil, nil, nil, false
	}

	first := rest[0]
	var length int
	var hdrLen int
	switch {
	case first < 0x80:
		length = int(first)
		hdrLen = 1
	case first == 0x81 || first == 0x82:
		numBytes := int(first & 0x7f)
		if len(rest) < 1+numBytes {
			return nil, nil, nil, false
		}
		for i := range numBytes {
			length = (length << 8) | int(rest[1+i])
		}
		hdrLen = 1 + numBytes
	default:
		return nil, nil, nil, false
	}
	if len(rest) < hdrLen+length {
		return nil, nil, nil, false
	}
	value := rest[hdrLen : hdrLen+length]
	tail := rest[hdrLen+length:]
	return tag, value, tail, true
}

func rdpNegParseGCCServerSecurity(gcc []byte) (uint32, uint32, bool) {
	if !bytes.HasPrefix(gcc, rdpNegGCCOID) {
		return 0, 0, false
	}
	rem := gcc[len(rdpNegGCCOID):]
	pduLen, consumed, ok := rdpNegReadPERLength(rem)
	if !ok || consumed+pduLen > len(rem) {
		return 0, 0, false
	}
	pdu := rem[consumed : consumed+pduLen]

	idx := bytes.Index(pdu, rdpNegGCCServerKey)
	if idx < 0 {
		return 0, 0, false
	}
	afterKey := pdu[idx+len(rdpNegGCCServerKey):]
	udLen, udConsumed, ok := rdpNegReadPERLength(afterKey)
	if !ok || udConsumed+udLen > len(afterKey) {
		return 0, 0, false
	}
	blocks := afterKey[udConsumed : udConsumed+udLen]

	for len(blocks) >= 4 {
		blockType := binary.LittleEndian.Uint16(blocks[0:2])
		blockLen := int(binary.LittleEndian.Uint16(blocks[2:4]))
		if blockLen < 4 || blockLen > len(blocks) {
			return 0, 0, false
		}
		if blockType == rdpNegUDServerSecurity {
			if blockLen < 12 {
				return 0, 0, false
			}
			method := binary.LittleEndian.Uint32(blocks[4:8])
			level := binary.LittleEndian.Uint32(blocks[8:12])
			return method, level, true
		}
		blocks = blocks[blockLen:]
	}
	return 0, 0, false
}

func rdpNegReadPERLength(data []byte) (int, int, bool) {
	if len(data) == 0 {
		return 0, 0, false
	}
	b0 := data[0]
	if b0&0x80 == 0 {
		return int(b0), 1, true
	}
	if b0&0xC0 == 0x80 {
		if len(data) < 2 {
			return 0, 0, false
		}
		return (int(b0&0x3F) << 8) | int(data[1]), 2, true
	}
	return 0, 0, false
}

func rdpNegEncryptionLabel(level uint32) string {
	switch level {
	case 0:
		return "none"
	case 1:
		return "low"
	case 2:
		return "client_compatible"
	case 3:
		return "high"
	case 4:
		return "fips"
	default:
		return ""
	}
}
