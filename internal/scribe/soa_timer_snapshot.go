package scribe

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	maxSOATimerSnapshotBytes = 16 << 20
	maxSOATimerCaptureFrames = 65_536
)

var errInvalidSOAPCAP = errors.New("invalid or incomplete saved SOA capture")

// SOATimerSnapshot stores one historical apex SOA observation and its measured
// IPv4 DNS peer.
type SOATimerSnapshot struct {
	peer                   netip.Addr
	refresh, retry, expire uint32
	observedAt             string
}

// LoadSOATimerSnapshot reads an uncompressed classic PCAP v2.4 Ethernet capture
// with a single unambiguous IPv4/UDP apex SOA exchange. Both empty arguments
// disable the snapshot. Errors omit the file path and packet contents.
func LoadSOATimerSnapshot(path, zone string) (*SOATimerSnapshot, error) {
	if path == "" && zone == "" {
		return nil, nil
	}
	apex := normalizeCRTShHostname(zone)
	if path == "" || apex == "" {
		return nil, errors.New("saved SOA capture requires a file and an exact DNS zone")
	}
	data, err := readLocalSnapshot(path, maxSOATimerSnapshotBytes)
	if err != nil {
		return nil, errors.New("saved SOA capture must be a readable, stable regular file of 1 byte to 16 MiB")
	}
	return readSOAPCAP(data, apex+".")
}

// Lookup returns a fresh measurement map for the measured peer. Scan and module
// admission are the caller's responsibility.
func (s *SOATimerSnapshot) Lookup(ip netip.Addr) map[string]any {
	if s == nil || !ip.IsValid() || s.peer != ip.Unmap() {
		return nil
	}
	result := map[string]any{
		"refresh_seconds": int64(s.refresh),
		"retry_seconds":   int64(s.retry),
		"expire_seconds":  int64(s.expire),
	}
	if s.observedAt != "" {
		result["observed_at"] = s.observedAt
	}
	return result
}

type soaExchangeKey struct {
	client, peer netip.Addr
	clientPort   uint16
	id           uint16
}

type soaExchange struct {
	requestAt time.Time
	request   bool
	invalid   bool
	snapshot  *SOATimerSnapshot
}

func readSOAPCAP(data []byte, apex string) (*SOATimerSnapshot, error) {
	const globalHeader = 24
	const recordHeader = 16
	if len(data) < globalHeader {
		return nil, errInvalidSOAPCAP
	}

	// Read the envelope here to validate raw timestamp fractions and lengths
	// before conversion, allocation, or slicing.
	var order binary.ByteOrder = binary.BigEndian
	var units uint32
	switch binary.BigEndian.Uint32(data[:4]) {
	case 0xd4c3b2a1:
		order, units = binary.LittleEndian, 1_000_000
	case 0xa1b2c3d4:
		units = 1_000_000
	case 0x4d3cb2a1:
		order, units = binary.LittleEndian, 1_000_000_000
	case 0xa1b23c4d:
		units = 1_000_000_000
	default:
		return nil, errInvalidSOAPCAP
	}
	snaplen := order.Uint32(data[16:20])
	if order.Uint16(data[4:6]) != 2 || order.Uint16(data[6:8]) != 4 ||
		order.Uint32(data[20:24]) != 1 || snaplen == 0 {
		return nil, errInvalidSOAPCAP
	}

	exchanges := make(map[soaExchangeKey]soaExchange)
	data = data[globalHeader:]
	for frames := 0; len(data) != 0; frames++ {
		if frames >= maxSOATimerCaptureFrames || len(data) < recordHeader {
			return nil, errInvalidSOAPCAP
		}
		seconds, fraction := order.Uint32(data[:4]), order.Uint32(data[4:8])
		size, originalSize := order.Uint32(data[8:12]), order.Uint32(data[12:16])
		data = data[recordHeader:]
		if size < 14 || size != originalSize || size > snaplen || size > uint32(len(data)) {
			return nil, errInvalidSOAPCAP
		}
		var observed time.Time
		if fraction < units && (seconds != 0 || fraction != 0) {
			observed = time.Unix(int64(seconds), int64(fraction)*(1_000_000_000/int64(units))).UTC()
		}
		frame := data[:size]
		data = data[size:]
		key, reply, payload, err := soaDNSDatagram(frame)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			recordSOAExchange(exchanges, key, reply, payload, apex, observed)
		}
	}

	var result *SOATimerSnapshot
	for _, exchange := range exchanges {
		if exchange.snapshot == nil {
			continue
		}
		if exchange.invalid || result != nil {
			return nil, errors.New("saved SOA capture contains ambiguous exchanges")
		}
		result = exchange.snapshot
	}
	if result == nil {
		return nil, errors.New("saved SOA capture has no unambiguous authoritative exchange for the configured zone")
	}
	return result, nil
}

// soaDNSDatagram returns nil payload for traffic outside the transport subset.
func soaDNSDatagram(frame []byte) (key soaExchangeKey, reply bool, payload []byte, err error) {
	const ethernetHeader = 14
	const minimumIPv4Header = 20
	const udpHeader = 8
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return key, false, nil, nil
	}
	ip := frame[ethernetHeader:]
	if len(ip) < minimumIPv4Header || ip[0]>>4 != 4 {
		return key, false, nil, errInvalidSOAPCAP
	}
	if ip[9] != 17 {
		return key, false, nil, nil
	}
	fragment := binary.BigEndian.Uint16(ip[6:8])
	if fragment&0x1fff != 0 {
		return key, false, nil, nil
	}
	headerLen := int(ip[0]&0xf) * 4
	if headerLen < minimumIPv4Header || headerLen+udpHeader > len(ip) ||
		!validIPv4Options(ip[minimumIPv4Header:headerLen]) {
		return key, false, nil, errInvalidSOAPCAP
	}
	udp := ip[headerLen:]
	source, destination := binary.BigEndian.Uint16(udp[:2]), binary.BigEndian.Uint16(udp[2:4])
	if (source == 53) == (destination == 53) || source == 0 || destination == 0 {
		return key, false, nil, nil
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if fragment&0xa000 != 0 || totalLen > len(ip) || udpLen != totalLen-headerLen || udpLen < udpHeader+2 {
		return key, false, nil, errInvalidSOAPCAP
	}
	src := netip.AddrFrom4([4]byte(ip[12:16]))
	dst := netip.AddrFrom4([4]byte(ip[16:20]))
	if !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() || src == dst {
		return key, false, nil, nil
	}
	key = soaExchangeKey{client: src, peer: dst, clientPort: source, id: binary.BigEndian.Uint16(udp[8:10])}
	reply = source == 53
	if reply {
		key.client, key.peer, key.clientPort = dst, src, destination
	}
	return key, reply, udp[udpHeader:udpLen], nil
}

func validIPv4Options(options []byte) bool {
	for i := 0; i < len(options); {
		switch options[i] {
		case 0: // End of Option List; RFC 791 pads remaining header bytes with zero.
			for _, b := range options[i+1:] {
				if b != 0 {
					return false
				}
			}
			return true
		case 1: // No Operation
			i++
		default:
			if i+1 >= len(options) {
				return false
			}
			optLen := int(options[i+1])
			if optLen < 2 || i+optLen > len(options) {
				return false
			}
			i += optLen
		}
	}
	return true
}

func recordSOAExchange(exchanges map[soaExchangeKey]soaExchange, key soaExchangeKey, reply bool, msg []byte, apex string, observed time.Time) {
	const dnsHeader = 12
	exchange := exchanges[key]
	if len(msg) >= dnsHeader && binary.BigEndian.Uint16(msg[4:6]) != 0 {
		question, off, err := dns.UnpackDomainName(msg, dnsHeader)
		if err == nil && off+4 <= len(msg) {
			if !strings.EqualFold(question, apex) ||
				binary.BigEndian.Uint16(msg[off:off+2]) != dns.TypeSOA ||
				binary.BigEndian.Uint16(msg[off+2:off+4]) != dns.ClassINET {
				return
			}
			if !exchange.invalid {
				updateSOAExchange(&exchange, key.peer, reply, msg, off+4, apex, observed)
				exchanges[key] = exchange
			}
			return
		}
	}
	// A missing or undecodable question on this tuple/ID cannot corroborate
	// the exchange and prevents a subsequent packet from resolving it.
	exchange.invalid = true
	exchanges[key] = exchange
}

func updateSOAExchange(exchange *soaExchange, peer netip.Addr, reply bool, msg []byte, offset int, apex string, observed time.Time) {
	flags := binary.BigEndian.Uint16(msg[2:4])
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	answerCount := binary.BigEndian.Uint16(msg[6:8])
	authorityCount := binary.BigEndian.Uint16(msg[8:10])
	additionalCount := binary.BigEndian.Uint16(msg[10:12])
	// Reject non-QUERY opcode, TC, reserved Z, or nonzero base RCODE.
	if qdCount != 1 || flags&0x7a4f != 0 || (flags&0x8000 != 0) != reply ||
		(reply && (flags&0x0400 == 0 || !exchange.request || exchange.snapshot != nil)) ||
		(!reply && (flags&0x0400 != 0 || exchange.request || answerCount != 0 || authorityCount != 0)) {
		exchange.invalid = true
		return
	}
	soa, valid := readSOARecords(msg, offset, int(answerCount), int(authorityCount), int(additionalCount), apex)
	if !valid || (reply && soa == nil) {
		exchange.invalid = true
		return
	}
	if !reply {
		exchange.request, exchange.requestAt = true, observed
		return
	}
	snapshot := &SOATimerSnapshot{peer: peer, refresh: soa.Refresh, retry: soa.Retry, expire: soa.Expire}
	if !observed.IsZero() && !exchange.requestAt.IsZero() && !observed.Before(exchange.requestAt) {
		snapshot.observedAt = observed.Format(time.RFC3339Nano)
	}
	exchange.snapshot = snapshot
}

func readSOARecords(msg []byte, offset, answers, authority, additional int, apex string) (*dns.SOA, bool) {
	var soa *dns.SOA
	var seenOPT bool
	for i := range answers + authority + additional {
		rr, next, err := dns.UnpackRR(msg, offset)
		if err != nil || next <= offset {
			return nil, false
		}
		offset = next
		if opt, ok := rr.(*dns.OPT); ok {
			if seenOPT || i < answers+authority || opt.Hdr.Name != "." || opt.Version() != 0 || opt.ExtendedRcode() != 0 {
				return nil, false
			}
			seenOPT = true
		}
		h := rr.Header()
		if i >= answers || h.Class != dns.ClassINET || !strings.EqualFold(h.Name, apex) {
			continue
		}
		switch h.Rrtype {
		case dns.TypeCNAME:
			return nil, false
		case dns.TypeSOA:
			record, ok := rr.(*dns.SOA)
			if !ok || soa != nil || !completeSOARData(msg, next-int(h.Rdlength), next) {
				return nil, false
			}
			soa = record
		}
	}
	return soa, offset == len(msg)
}

// The DNS decoder can return a partially decoded SOA at end of input. Require
// two wire names followed by all five uint32 fields, including the two unused
// fields, within the declared RDATA.
func completeSOARData(msg []byte, start, end int) bool {
	_, off, err := dns.UnpackDomainName(msg[:end], start)
	if err != nil {
		return false
	}
	_, off, err = dns.UnpackDomainName(msg[:end], off)
	return err == nil && end-off == 5*4
}
