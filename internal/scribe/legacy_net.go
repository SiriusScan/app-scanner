package scribe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

// Exported capability names for Wave A C4-4 defensive posture inspection.
const (
	CapNetLegacyProbe = "net.legacy_probe"
	CapLDAPAnonSearch = "ldap.anon_search"
)

const (
	netLegacyTimeout         = 3 * time.Second
	netLegacyShortDrain      = 50 * time.Millisecond
	netLegacyTelnetReadLimit = 512
	netLegacyRexecReadLimit  = 512
	netLegacyUDPReadLimit    = 4096
	netLegacyNFSReadLimit    = 65536
	netLegacyNFSMaxFrags     = 64
	netLegacyNFSMaxExports   = 1024
	netLegacyNFSMaxGroups    = 1024
	netLegacyNFSMaxStrLen    = 4096
	netLegacyNFSMaxVerfLen   = 400
	netLegacyIPPBodyLimit    = 256 << 10
	netLegacyIPPMaxAttrs     = 2048
	netLegacyIPPMaxCats      = 128
	netLegacyMDNSQName       = "_services._dns-sd._udp.local"

	ldapAnonTimeout        = 3 * time.Second
	ldapAnonMaxBaseDNLen   = 256
	ldapAnonMaxAttrLen     = 64
	ldapAnonMaxReplyFrames = 4
)

// NetLegacyProbe implements "net.legacy_probe": strictly bounded, zero-credential
// protocol posture probes for legacy and discovery services. It returns typed
// posture facts only and never retains raw binary bytes, paths, hostnames,
// usernames, or job/error text.
func NetLegacyProbe(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("net.legacy_probe context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Port == 0 {
		return nil, fmt.Errorf("net.legacy_probe requires a nonzero target port")
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("net.legacy_probe requires an options map")
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("net.legacy_probe options must be a map")
	}
	proto, ok := opts["protocol"].(string)
	if !ok || proto == "" {
		return nil, fmt.Errorf("net.legacy_probe requires a non-empty protocol string")
	}

	switch proto {
	case "telnet":
		return netLegacyProbeTelnet(ctx, target)
	case "rexec":
		return netLegacyProbeRexec(ctx, target)
	case "xdmcp":
		return netLegacyProbeXDMCP(ctx, target)
	case "ntp_mode6":
		return netLegacyProbeNTPMode6(ctx, target)
	case "mdns_unicast":
		return netLegacyProbeMDNSUnicast(ctx, target)
	case "nfs_export":
		return netLegacyProbeNFSExport(ctx, target, opts)
	case "ipp_get_jobs":
		return netLegacyProbeIPPGetJobs(ctx, target, opts)
	default:
		return nil, fmt.Errorf("unsupported net.legacy_probe protocol %q", proto)
	}
}

func netLegacyTargetAddr(target sdk.Target) string {
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(int(target.Port)))
}

func netLegacyIsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func netLegacyDialBound(ctx context.Context, network, addr string) (net.Conn, time.Time, context.CancelFunc, error) {
	probeCtx, cancel := context.WithTimeout(ctx, netLegacyTimeout)
	conn, err := (&net.Dialer{}).DialContext(probeCtx, network, addr)
	if err != nil {
		cancel()
		return nil, time.Time{}, nil, err
	}
	deadline, _ := probeCtx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		cancel()
		return nil, time.Time{}, nil, err
	}
	stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	cleanup := func() {
		stop()
		_ = conn.Close()
		cancel()
	}
	return conn, deadline, cleanup, nil
}

func netLegacyReadBoundedChunk(conn net.Conn, limit int, deadline time.Time) ([]byte, bool, error) {
	buf := make([]byte, limit)
	n, err := conn.Read(buf)
	if n == 0 {
		if errors.Is(err, io.EOF) {
			return nil, true, nil
		}
		return nil, false, err
	}
	if err != nil {
		if errors.Is(err, io.EOF) || netLegacyIsTimeout(err) {
			return buf[:n], true, nil
		}
		return buf[:n], true, nil
	}
	// Briefly drain any immediately-following fragment from split writes.
	if n < limit {
		shortDeadline := time.Now().Add(netLegacyShortDrain)
		if shortDeadline.After(deadline) {
			shortDeadline = deadline
		}
		if setErr := conn.SetReadDeadline(shortDeadline); setErr == nil {
			for n < limit {
				m, readErr := conn.Read(buf[n:])
				n += m
				if readErr != nil {
					break
				}
			}
		}
	}
	return buf[:n], true, nil
}

func netLegacyWriteAll(w io.Writer, data []byte) error {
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

// --- Telnet ---

func netLegacyProbeTelnet(ctx context.Context, target sdk.Target) (any, error) {
	if target.Protocol != "tcp" || target.TLS {
		return nil, fmt.Errorf("telnet probe requires a cleartext TCP target")
	}
	conn, deadline, cleanup, err := netLegacyDialBound(ctx, "tcp", netLegacyTargetAddr(target))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	data, complete, _ := netLegacyReadBoundedChunk(conn, netLegacyTelnetReadLimit, deadline)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !complete {
		return map[string]any{
			"complete":   false,
			"recognized": false,
			"iac_count":  int64(0),
		}, nil
	}

	recognized, iacCount := netLegacyParseTelnet(data)
	return map[string]any{
		"complete":   true,
		"recognized": recognized,
		"iac_count":  iacCount,
	}, nil
}

func netLegacyLooksLikeTLSRecord(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	// TLS record types 0x14..0x17 with version 0x03 0x00..0x04 (SSL 3.0 - TLS 1.3).
	return data[0] >= 0x14 && data[0] <= 0x17 && data[1] == 0x03 && data[2] <= 0x04
}

func netLegacyLooksLikeHTTPOrSSH(data []byte) bool {
	return bytes.HasPrefix(data, []byte("HTTP/")) ||
		bytes.HasPrefix(data, []byte("SSH-")) ||
		bytes.HasPrefix(data, []byte("<!DOCTYPE")) ||
		bytes.HasPrefix(data, []byte("<html"))
}

func netLegacyParseTelnet(data []byte) (bool, int64) {
	if len(data) == 0 || netLegacyLooksLikeHTTPOrSSH(data) || netLegacyLooksLikeTLSRecord(data) {
		return false, 0
	}
	var iacCount int64
	var bannerText []byte
	truncatedAtCap := len(data) == netLegacyTelnetReadLimit

	for i := 0; i < len(data); {
		if data[i] == 0xff {
			if i+1 >= len(data) {
				if truncatedAtCap && iacCount >= 1 {
					break
				}
				return false, 0
			}
			cmd := data[i+1]
			switch {
			case cmd >= 0xfb && cmd <= 0xfe: // WILL, WONT, DO, DONT
				if i+2 >= len(data) {
					if truncatedAtCap && iacCount >= 1 {
						i = len(data)
						continue
					}
					return false, 0
				}
				iacCount++
				i += 3
			case cmd == 0xfa: // SB ... IAC SE
				end := -1
				for j := i + 2; j+1 < len(data); j++ {
					if data[j] == 0xff && data[j+1] == 0xf0 {
						end = j + 2
						break
					}
				}
				if end < 0 {
					if truncatedAtCap && iacCount >= 1 {
						i = len(data)
						continue
					}
					return false, 0
				}
				i = end
			case cmd >= 0xf0 && cmd <= 0xf9 || cmd == 0xff:
				i += 2
			default:
				// Random binary 0xff followed by a non-Telnet command byte.
				return false, 0
			}
			continue
		}

		b := data[i]
		if (b >= 0x20 && b <= 0x7e) || b == '\r' || b == '\n' || b == '\t' || b == 0x00 || b == '\b' || b == '\a' || b == '\f' {
			bannerText = append(bannerText, b)
			i++
			continue
		}
		return false, 0
	}

	if iacCount < 1 {
		return false, 0
	}
	trimmed := bytes.TrimLeft(bannerText, "\r\n\t\x00 ")
	if netLegacyLooksLikeHTTPOrSSH(trimmed) {
		return false, 0
	}
	return true, iacCount
}

// --- Rexec ---

func netLegacyProbeRexec(ctx context.Context, target sdk.Target) (any, error) {
	if target.Protocol != "tcp" || target.TLS {
		return nil, fmt.Errorf("rexec probe requires a cleartext TCP target")
	}
	conn, deadline, cleanup, err := netLegacyDialBound(ctx, "tcp", netLegacyTargetAddr(target))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// Zero-credential bounded probe: port "0", empty user, empty password, empty command.
	const probe = "0\x00\x00\x00\x00"
	if err := netLegacyWriteAll(conn, []byte(probe)); err != nil {
		return nil, err
	}

	data, complete, _ := netLegacyReadBoundedChunk(conn, netLegacyRexecReadLimit, deadline)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !complete {
		return map[string]any{
			"complete":   false,
			"recognized": false,
			"error_byte": int64(-1),
		}, nil
	}
	if len(data) == 0 {
		return map[string]any{
			"complete":   true,
			"recognized": false,
			"error_byte": int64(-1),
		}, nil
	}

	recognized, errByte := netLegacyParseRexec(data)
	return map[string]any{
		"complete":   true,
		"recognized": recognized,
		"error_byte": errByte,
	}, nil
}

func netLegacyParseRexec(data []byte) (bool, int64) {
	if len(data) == 0 {
		return false, -1
	}
	errByte := int64(data[0])
	if data[0] != 0x01 || len(data) < 2 {
		return false, errByte
	}
	msg := data[1:]
	// Allow optional single trailing NUL used by some rexecd implementations.
	if len(msg) > 0 && msg[len(msg)-1] == 0x00 {
		msg = msg[:len(msg)-1]
	}
	if len(msg) == 0 {
		return false, errByte
	}
	printableCount := 0
	for _, b := range msg {
		if b >= 0x20 && b <= 0x7e {
			printableCount++
			continue
		}
		if b == '\r' || b == '\n' || b == '\t' {
			continue
		}
		return false, errByte
	}
	if printableCount == 0 {
		return false, errByte
	}
	return true, errByte
}

// --- XDMCP ---

func netLegacyProbeXDMCP(ctx context.Context, target sdk.Target) (any, error) {
	if target.Protocol != "udp" || target.TLS {
		return nil, fmt.Errorf("xdmcp probe requires a cleartext UDP target")
	}
	conn, _, cleanup, err := netLegacyDialBound(ctx, "udp", netLegacyTargetAddr(target))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// 7-byte XDMCP Query: version=1, opcode=2 (Query), length=1, auth_count=0.
	query := []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00}
	if err := netLegacyWriteAll(conn, query); err != nil {
		return nil, err
	}

	buf := make([]byte, netLegacyUDPReadLimit+1)
	n, err := conn.Read(buf)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return map[string]any{
			"complete":   false,
			"recognized": false,
			"opcode":     int64(0),
			"willing":    false,
		}, nil
	}
	if n > netLegacyUDPReadLimit {
		return map[string]any{
			"complete":   true,
			"recognized": false,
			"opcode":     int64(0),
			"willing":    false,
		}, nil
	}

	recognized, opcode, willing := netLegacyParseXDMCP(buf[:n])
	return map[string]any{
		"complete":   true,
		"recognized": recognized,
		"opcode":     opcode,
		"willing":    willing,
	}, nil
}

func netLegacyParseXDMCP(reply []byte) (recognized bool, opcode int64, willing bool) {
	if len(reply) < 6 {
		return false, 0, false
	}
	version := binary.BigEndian.Uint16(reply[0:2])
	op := binary.BigEndian.Uint16(reply[2:4])
	bodyLen := int(binary.BigEndian.Uint16(reply[4:6]))
	if version != 1 || (op != 3 && op != 4) {
		return false, int64(op), false
	}
	if bodyLen < 0 || 6+bodyLen != len(reply) {
		return false, int64(op), false
	}
	return true, int64(op), op == 3
}

// --- NTP Mode 6 ---

func netLegacyProbeNTPMode6(ctx context.Context, target sdk.Target) (any, error) {
	if target.Protocol != "udp" || target.TLS {
		return nil, fmt.Errorf("ntp_mode6 probe requires a cleartext UDP target")
	}
	conn, _, cleanup, err := netLegacyDialBound(ctx, "udp", netLegacyTargetAddr(target))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// 12-byte NTPv2 Mode 6 READVAR with sequence=1, assoc=0, offset=0, count=0.
	req := []byte{
		0x16, 0x02, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	if err := netLegacyWriteAll(conn, req); err != nil {
		return nil, err
	}

	buf := make([]byte, netLegacyUDPReadLimit+1)
	n, err := conn.Read(buf)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return map[string]any{
			"complete":    false,
			"recognized":  false,
			"mode":        int64(0),
			"opcode":      int64(0),
			"is_error":    false,
			"status_word": int64(0),
		}, nil
	}
	if n > netLegacyUDPReadLimit {
		return map[string]any{
			"complete":    true,
			"recognized":  false,
			"mode":        int64(0),
			"opcode":      int64(0),
			"is_error":    false,
			"status_word": int64(0),
		}, nil
	}

	recognized, mode, opcode, isErr, statusWord := netLegacyParseNTPMode6(buf[:n])
	return map[string]any{
		"complete":    true,
		"recognized":  recognized,
		"mode":        mode,
		"opcode":      opcode,
		"is_error":    isErr,
		"status_word": statusWord,
	}, nil
}

func netLegacyParseNTPMode6(reply []byte) (recognized bool, mode, opcode int64, isErr bool, statusWord int64) {
	if len(reply) < 12 {
		return false, 0, 0, false, 0
	}
	mode = int64(reply[0] & 0x07)
	isResp := (reply[1] & 0x80) != 0
	isErr = (reply[1] & 0x40) != 0
	opcode = int64(reply[1] & 0x1f)
	seq := binary.BigEndian.Uint16(reply[2:4])
	statusWord = int64(binary.BigEndian.Uint16(reply[4:6]))
	dataCount := int(binary.BigEndian.Uint16(reply[10:12]))

	if mode != 6 || !isResp || opcode != 2 || seq != 1 || 12+dataCount > len(reply) {
		return false, mode, opcode, isErr, statusWord
	}
	return true, mode, opcode, isErr, statusWord
}

// --- mDNS Unicast ---

func netLegacyProbeMDNSUnicast(ctx context.Context, target sdk.Target) (any, error) {
	if target.Protocol != "udp" || target.TLS {
		return nil, fmt.Errorf("mdns_unicast probe requires a cleartext UDP target")
	}
	canonicalName, err := validateDNSQueryName(netLegacyMDNSQName)
	if err != nil {
		return nil, err
	}
	wireFQDN := canonicalName + "."
	wireName, err := dnsmessage.NewName(wireFQDN)
	if err != nil {
		return nil, fmt.Errorf("encode mDNS query name: %w", err)
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate mDNS transaction ID: %w", err)
	}
	reqID := binary.BigEndian.Uint16(idBytes[:])

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: false,
		},
		Questions: []dnsmessage.Question{{
			Name:  wireName,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
		}},
	}
	queryWire, err := queryMsg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack mDNS query: %w", err)
	}

	probeCtx, cancel := context.WithTimeout(ctx, netLegacyTimeout)
	defer cancel()

	reply, err := exchangeDNSWire(probeCtx, "udp", netLegacyTargetAddr(target), queryWire)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if netLegacyIsTimeout(err) {
			return map[string]any{
				"complete":      false,
				"recognized":    false,
				"rcode":         "",
				"authoritative": false,
				"answer_count":  int64(0),
			}, nil
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return nil, err
		}
		return map[string]any{
			"complete":      false,
			"recognized":    false,
			"rcode":         "",
			"authoritative": false,
			"answer_count":  int64(0),
		}, nil
	}

	recognized, rcode, auth, answerCount := netLegacyParseMDNSReply(reply, reqID, wireFQDN)
	return map[string]any{
		"complete":      true,
		"recognized":    recognized,
		"rcode":         rcode,
		"authoritative": auth,
		"answer_count":  answerCount,
	}, nil
}

func netLegacyParseMDNSReply(reply []byte, reqID uint16, wireFQDN string) (recognized bool, rcode string, authoritative bool, answerCount int64) {
	var p dnsmessage.Parser
	header, err := p.Start(reply)
	if err != nil || !header.Response || header.ID != reqID || header.OpCode != 0 {
		return false, "", false, 0
	}
	q, err := p.Question()
	if err != nil {
		return false, "", false, 0
	}
	// Mask the RFC 6762 unicast/cache-flush top bit (0x8000) when checking ClassINET.
	if !strings.EqualFold(q.Name.String(), wireFQDN) || q.Type != dnsmessage.TypePTR || (q.Class&0x7fff) != dnsmessage.ClassINET {
		return false, "", false, 0
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return false, "", false, 0
	}

	var count int64
	for entries := 0; entries < maxDNSAnswerEntries; entries++ {
		if _, err := p.AnswerHeader(); errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		} else if err != nil {
			return false, "", false, 0
		}
		if err := p.SkipAnswer(); err != nil {
			return false, "", false, 0
		}
		count++
	}
	return true, dnsRCodeName(header.RCode), header.Authoritative, count
}

// --- NFS MOUNT EXPORT ---

func netLegacyParseMountVersion(opts map[string]any) (uint32, error) {
	raw, exists := opts["vers"]
	if !exists || raw == nil {
		return 3, nil
	}
	var v int64
	switch n := raw.(type) {
	case int64:
		v = n
	case int:
		v = int64(n)
	case float64:
		if n != float64(int64(n)) {
			return 0, fmt.Errorf("nfs_export vers must be 1 or 3")
		}
		v = int64(n)
	default:
		return 0, fmt.Errorf("nfs_export vers must be an integer (1 or 3)")
	}
	if v != 1 && v != 3 {
		return 0, fmt.Errorf("nfs_export vers must be 1 or 3, got %d", v)
	}
	return uint32(v), nil
}

func netLegacyProbeNFSExport(ctx context.Context, target sdk.Target, opts map[string]any) (any, error) {
	if (target.Protocol != "tcp" && target.Protocol != "udp") || target.TLS {
		return nil, fmt.Errorf("nfs_export probe requires a cleartext TCP or UDP target")
	}
	mountVers, err := netLegacyParseMountVersion(opts)
	if err != nil {
		return nil, err
	}

	var xidBytes [4]byte
	if _, err := rand.Read(xidBytes[:]); err != nil {
		return nil, fmt.Errorf("generate ONC-RPC xid: %w", err)
	}
	xid := binary.BigEndian.Uint32(xidBytes[:])

	// ONC-RPC v2 CALL: prog=100005 (MOUNT), vers=3|1, proc=5 (EXPORT), AUTH_NULL cred & verf.
	call := make([]byte, 40)
	binary.BigEndian.PutUint32(call[0:4], xid)
	binary.BigEndian.PutUint32(call[4:8], 0)        // CALL
	binary.BigEndian.PutUint32(call[8:12], 2)       // RPC version 2
	binary.BigEndian.PutUint32(call[12:16], 100005) // MOUNT program
	binary.BigEndian.PutUint32(call[16:20], mountVers)
	binary.BigEndian.PutUint32(call[20:24], 5) // EXPORT procedure
	// bytes 24..39 are AUTH_NULL cred (0,0) and AUTH_NULL verf (0,0).

	conn, _, cleanup, err := netLegacyDialBound(ctx, target.Protocol, netLegacyTargetAddr(target))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	var reply []byte
	var complete bool
	if target.Protocol == "tcp" {
		frame := make([]byte, 4+len(call))
		binary.BigEndian.PutUint32(frame[0:4], 0x80000000|uint32(len(call)))
		copy(frame[4:], call)
		if err := netLegacyWriteAll(conn, frame); err != nil {
			return nil, err
		}
		reply, complete = netLegacyReadONCRPCTCP(conn)
	} else {
		if err := netLegacyWriteAll(conn, call); err != nil {
			return nil, err
		}
		buf := make([]byte, netLegacyNFSReadLimit+1)
		n, readErr := conn.Read(buf)
		if readErr == nil && n <= netLegacyNFSReadLimit {
			reply = buf[:n]
			complete = true
		} else if readErr == nil {
			complete = true
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !complete {
		return map[string]any{
			"complete":           false,
			"recognized":         false,
			"mount_version":      int64(mountVers),
			"export_count":       int64(0),
			"world_export_count": int64(0),
		}, nil
	}

	recognized, exportCount, worldCount := netLegacyParseNFSExportReply(reply, xid)
	return map[string]any{
		"complete":           true,
		"recognized":         recognized,
		"mount_version":      int64(mountVers),
		"export_count":       exportCount,
		"world_export_count": worldCount,
	}, nil
}

func netLegacyReadONCRPCTCP(r io.Reader) ([]byte, bool) {
	var out []byte
	var hdr [4]byte
	for frag := 0; frag < netLegacyNFSMaxFrags; frag++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, false
		}
		marker := binary.BigEndian.Uint32(hdr[:])
		last := (marker & 0x80000000) != 0
		fragLen := int(marker & 0x7fffffff)
		if fragLen < 0 || fragLen > netLegacyNFSReadLimit-len(out) {
			return nil, true
		}
		if fragLen > 0 {
			chunk := make([]byte, fragLen)
			if _, err := io.ReadFull(r, chunk); err != nil {
				return nil, false
			}
			out = append(out, chunk...)
		}
		if last {
			return out, true
		}
	}
	return nil, true
}

func netLegacyReadXDRUint32(data []byte, off *int) (uint32, bool) {
	if *off < 0 || len(data)-*off < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(data[*off : *off+4])
	*off += 4
	return v, true
}

func netLegacyReadXDRString(data []byte, off *int, maxLen int) ([]byte, bool) {
	rawLen, ok := netLegacyReadXDRUint32(data, off)
	if !ok || rawLen > uint32(maxLen) {
		return nil, false
	}
	n := int(rawLen)
	padded := (n + 3) &^ 3
	if len(data)-*off < padded {
		return nil, false
	}
	s := data[*off : *off+n]
	*off += padded
	return s, true
}

func netLegacyIsWorldNFSGroup(raw []byte) bool {
	s := strings.TrimSpace(string(raw))
	if s == "*" || s == "0.0.0.0/0" || s == "::/0" {
		return true
	}
	return strings.EqualFold(s, "everyone")
}

func netLegacyParseNFSExportReply(reply []byte, expectedXID uint32) (recognized bool, exportCount, worldCount int64) {
	off := 0
	xid, ok := netLegacyReadXDRUint32(reply, &off)
	if !ok || xid != expectedXID {
		return false, 0, 0
	}
	msgType, ok := netLegacyReadXDRUint32(reply, &off)
	if !ok || msgType != 1 { // REPLY
		return false, 0, 0
	}
	replyStat, ok := netLegacyReadXDRUint32(reply, &off)
	if !ok || replyStat != 0 { // MSG_ACCEPTED
		return false, 0, 0
	}
	// Verifier: flavor + opaque body
	if _, ok := netLegacyReadXDRUint32(reply, &off); !ok {
		return false, 0, 0
	}
	if _, ok := netLegacyReadXDRString(reply, &off, netLegacyNFSMaxVerfLen); !ok {
		return false, 0, 0
	}
	acceptStat, ok := netLegacyReadXDRUint32(reply, &off)
	if !ok || acceptStat != 0 { // SUCCESS
		return false, 0, 0
	}

	// XDR exports linked list: opt_next (0|1) -> dirpath string -> groups list -> opt_next ...
	hasNode, ok := netLegacyReadXDRUint32(reply, &off)
	if !ok || (hasNode != 0 && hasNode != 1) {
		return false, 0, 0
	}
	for hasNode == 1 {
		if exportCount >= netLegacyNFSMaxExports {
			return false, 0, 0
		}
		// Skip dirpath without retaining it.
		if _, ok := netLegacyReadXDRString(reply, &off, netLegacyNFSMaxStrLen); !ok {
			return false, 0, 0
		}

		hasGroup, ok := netLegacyReadXDRUint32(reply, &off)
		if !ok || (hasGroup != 0 && hasGroup != 1) {
			return false, 0, 0
		}
		groupCount := 0
		isWorld := false
		for hasGroup == 1 {
			if groupCount >= netLegacyNFSMaxGroups {
				return false, 0, 0
			}
			groupBytes, ok := netLegacyReadXDRString(reply, &off, netLegacyNFSMaxStrLen)
			if !ok {
				return false, 0, 0
			}
			groupCount++
			if netLegacyIsWorldNFSGroup(groupBytes) {
				isWorld = true
			}
			hasGroup, ok = netLegacyReadXDRUint32(reply, &off)
			if !ok || (hasGroup != 0 && hasGroup != 1) {
				return false, 0, 0
			}
		}
		if groupCount == 0 {
			isWorld = true
		}
		exportCount++
		if isWorld {
			worldCount++
		}

		hasNode, ok = netLegacyReadXDRUint32(reply, &off)
		if !ok || (hasNode != 0 && hasNode != 1) {
			return false, 0, 0
		}
	}
	if off != len(reply) {
		return false, 0, 0
	}
	return true, exportCount, worldCount
}

// --- IPP Get-Jobs ---

func netLegacyProbeIPPGetJobs(ctx context.Context, target sdk.Target, opts map[string]any) (any, error) {
	if target.Protocol != "tcp" {
		return nil, fmt.Errorf("ipp_get_jobs probe requires a TCP target")
	}
	reqPath := "/"
	if rawPath, exists := opts["path"]; exists && rawPath != nil {
		p, ok := rawPath.(string)
		if !ok {
			return nil, fmt.Errorf("ipp_get_jobs path must be a string")
		}
		reqPath = p
	}
	u, err := originPath(reqPath)
	if err != nil {
		return nil, err
	}
	if target.TLS {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	portStr := strconv.Itoa(int(target.Port))
	uriHost := target.Host
	if uriHost == "" {
		uriHost = target.IP
	}
	u.Host = net.JoinHostPort(uriHost, portStr)

	printerPath := reqPath
	if printerPath == "/" {
		printerPath = "/printers/"
	}
	printerURI := fmt.Sprintf("ipp://%s%s", net.JoinHostPort(uriHost, portStr), printerPath)
	reqBody := netLegacyBuildIPPGetJobs(printerURI)

	probeCtx, cancel := context.WithTimeout(ctx, netLegacyTimeout)
	defer cancel()

	dialAddr := netLegacyTargetAddr(target)
	dialer := &net.Dialer{Timeout: netLegacyTimeout, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    netLegacyTimeout,
		ResponseHeaderTimeout:  netLegacyTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        scannerTLSConfig(target.Host),
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("IPP requires a TCP connection")
			}
			return dialer.DialContext(dialCtx, network, dialAddr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   netLegacyTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, u.String(), bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create IPP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/ipp")
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := client.Do(req)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return nil, err
		}
		return map[string]any{
			"complete":           false,
			"recognized":         false,
			"status_code":        int64(0),
			"job_count":          int64(0),
			"exposed_categories": []any{},
		}, nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, netLegacyIPPBodyLimit+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return map[string]any{
			"complete":           false,
			"recognized":         false,
			"status_code":        int64(0),
			"job_count":          int64(0),
			"exposed_categories": []any{},
		}, nil
	}
	if resp.StatusCode != http.StatusOK || len(body) > netLegacyIPPBodyLimit {
		return map[string]any{
			"complete":           true,
			"recognized":         false,
			"status_code":        int64(0),
			"job_count":          int64(0),
			"exposed_categories": []any{},
		}, nil
	}

	recognized, statusCode, jobCount, categories := netLegacyParseIPPResponse(body)
	return map[string]any{
		"complete":           true,
		"recognized":         recognized,
		"status_code":        statusCode,
		"job_count":          jobCount,
		"exposed_categories": categories,
	}, nil
}

func netLegacyAppendIPPAttr(dst []byte, valueTag byte, name, value string) []byte {
	dst = append(dst, valueTag)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(name)))
	dst = append(dst, name...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	dst = append(dst, value...)
	return dst
}

func netLegacyBuildIPPGetJobs(printerURI string) []byte {
	buf := make([]byte, 0, 96+len(printerURI))
	// IPP/1.1, Get-Jobs (0x000a), request-id=1, operation-attributes-tag (0x01).
	buf = append(buf, 0x01, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x01)
	buf = netLegacyAppendIPPAttr(buf, 0x47, "attributes-charset", "utf-8")
	buf = netLegacyAppendIPPAttr(buf, 0x48, "attributes-natural-language", "en")
	buf = netLegacyAppendIPPAttr(buf, 0x45, "printer-uri", printerURI)
	buf = append(buf, 0x03) // end-of-attributes-tag
	return buf
}

func netLegacyValidIPPAttrName(b []byte) bool {
	if len(b) == 0 || len(b) > 128 {
		return false
	}
	for _, ch := range b {
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit && ch != '-' && ch != '_' && ch != '.' {
			return false
		}
	}
	return true
}

func netLegacyParseIPPResponse(body []byte) (recognized bool, statusCode, jobCount int64, exposedCategories []any) {
	empty := []any{}
	if len(body) < 9 {
		return false, 0, 0, empty
	}
	verMajor := body[0]
	if verMajor != 1 && verMajor != 2 {
		return false, 0, 0, empty
	}
	status := int64(binary.BigEndian.Uint16(body[2:4]))
	reqID := binary.BigEndian.Uint32(body[4:8])
	if reqID != 1 {
		return false, 0, 0, empty
	}

	pos := 8
	inJobGroup := false
	sawEndTag := false
	seen := make(map[string]bool)
	categories := make([]string, 0, 16)
	attrCount := 0

	for pos < len(body) {
		tag := body[pos]
		pos++
		if tag == 0x03 {
			sawEndTag = true
			break
		}
		if tag <= 0x0f {
			// RFC 8010 / RFC 8011 group delimiter tags: 0x01..0x0a (excluding 0x03 handled above).
			if tag == 0x00 || tag > 0x0a {
				return false, 0, 0, empty
			}
			if tag == 0x02 { // job-attributes-tag
				jobCount++
				inJobGroup = true
			} else {
				inJobGroup = false
			}
			continue
		}
		if tag >= 0x80 {
			return false, 0, 0, empty
		}
		attrCount++
		if attrCount > netLegacyIPPMaxAttrs {
			return false, 0, 0, empty
		}
		if pos+2 > len(body) {
			return false, 0, 0, empty
		}
		nameLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+nameLen+2 > len(body) {
			return false, 0, 0, empty
		}
		nameBytes := body[pos : pos+nameLen]
		pos += nameLen
		valLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+valLen > len(body) {
			return false, 0, 0, empty
		}
		// Skip attribute value bytes without retaining them.
		pos += valLen

		if inJobGroup && nameLen > 0 && netLegacyValidIPPAttrName(nameBytes) {
			cat := string(nameBytes)
			if !seen[cat] && len(categories) < netLegacyIPPMaxCats {
				seen[cat] = true
				categories = append(categories, cat)
			}
		}
	}

	if !sawEndTag {
		return false, 0, 0, empty
	}
	sort.Strings(categories)
	out := make([]any, len(categories))
	for i, c := range categories {
		out[i] = c
	}
	return true, status, jobCount, out
}

// --- LDAP Anonymous Search ---

// LDAPAnonSearch implements "ldap.anon_search": sends one bounded, typesOnly=true
// LDAPv3 baseObject SearchRequest (sizeLimit=1, timeLimit=2) to a cleartext TCP
// IP endpoint without binding, confirming whether an entry and attribute name
// are anonymously readable without retaining any attribute value.
func LDAPAnonSearch(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("ldap.anon_search context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS || net.ParseIP(target.IP) == nil {
		return nil, fmt.Errorf("ldap.anon_search requires a cleartext TCP IP endpoint")
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("ldap.anon_search requires an options map")
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("ldap.anon_search options must be a map")
	}
	baseDN, ok := opts["base_dn"].(string)
	if !ok {
		return nil, fmt.Errorf("ldap.anon_search requires base_dn string")
	}
	if err := ldapAnonValidateBaseDN(baseDN); err != nil {
		return nil, err
	}
	attr, ok := opts["attribute"].(string)
	if !ok {
		return nil, fmt.Errorf("ldap.anon_search requires attribute string")
	}
	if err := ldapAnonValidateAttribute(attr); err != nil {
		return nil, err
	}

	reqWire := ldapAnonBuildSearchRequest(baseDN, attr)

	probeCtx, cancel := context.WithTimeout(ctx, ldapAnonTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", net.JoinHostPort(target.IP, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := probeCtx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if err := netLegacyWriteAll(conn, reqWire); err != nil {
		return nil, err
	}

	complete, resultCode, matchedEntry, attrPresent := ldapAnonReadSearchReply(conn, attr)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return map[string]any{
		"complete":          complete,
		"result_code":       resultCode,
		"matched_entry":     matchedEntry,
		"attribute_present": attrPresent,
	}, nil
}

func ldapAnonValidateBaseDN(baseDN string) error {
	if baseDN == "" {
		return fmt.Errorf("ldap.anon_search rejects empty RootDSE base_dn")
	}
	if len(baseDN) > ldapAnonMaxBaseDNLen {
		return fmt.Errorf("ldap.anon_search base_dn exceeds %d bytes", ldapAnonMaxBaseDNLen)
	}
	if strings.TrimSpace(baseDN) == "" {
		return fmt.Errorf("ldap.anon_search base_dn must not be blank")
	}
	for i := 0; i < len(baseDN); i++ {
		if baseDN[i] < 0x20 || baseDN[i] > 0x7e {
			return fmt.Errorf("ldap.anon_search base_dn must be printable ASCII")
		}
	}
	return nil
}

func ldapAnonValidAttrChars(attr string) bool {
	if len(attr) == 0 || len(attr) > ldapAnonMaxAttrLen {
		return false
	}
	for i := 0; i < len(attr); i++ {
		c := attr[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func ldapAnonValidateAttribute(attr string) error {
	if !ldapAnonValidAttrChars(attr) {
		return fmt.Errorf("ldap.anon_search attribute must match [A-Za-z0-9-]+ and be at most %d bytes", ldapAnonMaxAttrLen)
	}
	if asciiEqualFold(attr, "supportedSASLMechanisms") || asciiEqualFold(attr, "namingContexts") {
		return fmt.Errorf("ldap.anon_search rejects RootDSE-only attribute %q", attr)
	}
	return nil
}

func ldapAnonEncodeTLV(tag byte, value []byte) []byte {
	n := len(value)
	var out []byte
	switch {
	case n < 0x80:
		out = make([]byte, 0, 2+n)
		out = append(out, tag, byte(n))
	case n <= 0xff:
		out = make([]byte, 0, 3+n)
		out = append(out, tag, 0x81, byte(n))
	default:
		out = make([]byte, 0, 4+n)
		out = append(out, tag, 0x82, byte(n>>8), byte(n))
	}
	out = append(out, value...)
	return out
}

func ldapAnonBuildSearchRequest(baseDN, attr string) []byte {
	attrItem := ldapAnonEncodeTLV(0x04, []byte(attr))
	attrSeq := ldapAnonEncodeTLV(0x30, attrItem)

	var searchBody []byte
	searchBody = append(searchBody, ldapAnonEncodeTLV(0x04, []byte(baseDN))...) // baseObject
	searchBody = append(searchBody, 0x0a, 0x01, 0x00)                           // scope = baseObject (0)
	searchBody = append(searchBody, 0x0a, 0x01, 0x00)                           // derefAliases = neverDerefAliases (0)
	searchBody = append(searchBody, 0x02, 0x01, 0x01)                           // sizeLimit = 1
	searchBody = append(searchBody, 0x02, 0x01, 0x02)                           // timeLimit = 2
	searchBody = append(searchBody, 0x01, 0x01, 0xff)                           // typesOnly = true
	searchBody = append(searchBody, ldapAnonEncodeTLV(0x87, []byte("objectClass"))...)
	searchBody = append(searchBody, attrSeq...)

	searchReq := ldapAnonEncodeTLV(0x63, searchBody)
	var msgBody []byte
	msgBody = append(msgBody, 0x02, 0x01, 0x01) // messageID = 1
	msgBody = append(msgBody, searchReq...)
	return ldapAnonEncodeTLV(0x30, msgBody)
}

func ldapAnonParseEntry(raw []byte, targetAttr string) (attrPresent bool, ok bool) {
	entry := ldapFields(raw)
	dn := entry.take(0x04)
	attrsRaw := entry.take(0x30)
	if dn == nil || attrsRaw == nil || len(entry) != 0 {
		return false, false
	}
	attrs := ldapFields(attrsRaw)
	for len(attrs) > 0 {
		paRaw := attrs.take(0x30)
		if paRaw == nil {
			return false, false
		}
		pa := ldapFields(paRaw)
		attrType := pa.take(0x04)
		valsRaw := pa.take(0x31)
		if attrType == nil || valsRaw == nil || len(pa) != 0 {
			return false, false
		}
		// Never inspect or retain valsRaw; check only attribute name match.
		name := string(attrType)
		if ldapAnonValidAttrChars(name) && asciiEqualFold(name, targetAttr) {
			attrPresent = true
		}
	}
	return attrPresent, true
}

func ldapAnonParseDoneCode(raw []byte) (int64, bool) {
	done := ldapFields(raw)
	codeBytes := done.take(0x0a)
	matchedDN := done.take(0x04)
	diagnostic := done.take(0x04)
	if len(codeBytes) == 0 || len(codeBytes) > 2 || codeBytes[0]&0x80 != 0 || matchedDN == nil || diagnostic == nil {
		return -1, false
	}
	// Optional referral [3] (0xa3) — skip without retaining.
	if len(done) > 0 && done[0] == 0xa3 {
		if done.take(0xa3) == nil {
			return -1, false
		}
	}
	if len(done) != 0 {
		return -1, false
	}
	var code int64
	for _, b := range codeBytes {
		code = (code << 8) | int64(b)
	}
	return code, true
}

func ldapAnonConsumeOptionalControls(msg *ldapFields) bool {
	if len(*msg) == 0 {
		return true
	}
	if (*msg)[0] == 0xa0 {
		if msg.take(0xa0) == nil {
			return false
		}
	}
	return len(*msg) == 0
}

func ldapAnonReadSearchReply(stream io.Reader, targetAttr string) (complete bool, resultCode int64, matchedEntry, attrPresent bool) {
	reader := &io.LimitedReader{R: stream, N: ldapReplyLimit}
	for range ldapAnonMaxReplyFrames {
		tag, envelope, err := readLDAPValue(reader)
		if err != nil || tag != 0x30 {
			return false, -1, false, false
		}
		message := ldapFields(envelope)
		if id := message.take(0x02); len(id) != 1 || id[0] != 1 || len(message) == 0 {
			return false, -1, false, false
		}
		switch message[0] {
		case 0x64: // SearchResultEntry
			entryRaw := message.take(0x64)
			if entryRaw == nil || matchedEntry || !ldapAnonConsumeOptionalControls(&message) {
				return false, -1, false, false
			}
			present, ok := ldapAnonParseEntry(entryRaw, targetAttr)
			if !ok {
				return false, -1, false, false
			}
			matchedEntry = true
			if present {
				attrPresent = true
			}
		case 0x73: // SearchResultReference
			if message.take(0x73) == nil || !ldapAnonConsumeOptionalControls(&message) {
				return false, -1, false, false
			}
		case 0x65: // SearchResultDone
			doneRaw := message.take(0x65)
			if doneRaw == nil || !ldapAnonConsumeOptionalControls(&message) {
				return false, -1, false, false
			}
			code, ok := ldapAnonParseDoneCode(doneRaw)
			if !ok {
				return false, -1, false, false
			}
			return true, code, matchedEntry, attrPresent
		default:
			return false, -1, false, false
		}
	}
	return false, -1, false, false
}
