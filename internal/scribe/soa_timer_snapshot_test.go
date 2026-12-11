package scribe

import (
	"bytes"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/miekg/dns"
)

const soaTestZone = "private-zone.example."

var (
	soaTestClient = netip.MustParseAddr("192.0.2.1")
	soaTestPeer   = netip.MustParseAddr("198.51.100.53")
	soaTestAt     = time.Date(2026, 12, 11, 12, 34, 56, 123456789, time.UTC)
)

func soaTestMessages() (*dns.Msg, *dns.Msg) {
	request := new(dns.Msg)
	request.SetQuestion(soaTestZone, dns.TypeSOA)
	request.Id = 1
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.Authoritative = true
	reply.Question[0].Name = "PRIVATE-ZONE.EXAMPLE."
	reply.Compress = true
	reply.Answer = []dns.RR{&dns.SOA{
		Hdr:     dns.RR_Header{Name: soaTestZone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:      "private-mname.example.",
		Mbox:    "private-contact.example.",
		Serial:  9351,
		Refresh: 0,
		Retry:   4294967295,
		Expire:  1209600,
		Minttl:  300,
	}}
	return request, reply
}

func soaTestWire(t *testing.T, message *dns.Msg) []byte {
	t.Helper()
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func soaTestFrame(t *testing.T, src, dst netip.Addr, srcPort, dstPort uint16, wire []byte) []byte {
	t.Helper()
	ethernet := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: src.AsSlice(), DstIP: dst.AsSlice(), Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ethernet, ip, udp, gopacket.Payload(wire))
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func soaTestFrames(t *testing.T, request, reply *dns.Msg) ([]byte, []byte) {
	t.Helper()
	return soaTestFrame(t, soaTestClient, soaTestPeer, 20123, 53, soaTestWire(t, request)),
		soaTestFrame(t, soaTestPeer, soaTestClient, 53, 20123, soaTestWire(t, reply))
}

func soaTestPCAP(t *testing.T, nanos bool, frames ...[]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := pcapgo.NewWriter(&output)
	if nanos {
		writer = pcapgo.NewWriterNanos(&output)
	}
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, frame := range frames {
		info := gopacket.CaptureInfo{Timestamp: soaTestAt.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}
		if err := writer.WritePacket(info, frame); err != nil {
			t.Fatal(err)
		}
	}
	return output.Bytes()
}

func soaTestSave(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private-file.pcap")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSOATimerSnapshotObservation(t *testing.T) {
	request, reply := soaTestMessages()
	other := reply.Copy()
	other.Question[0].Name = "unrelated.example."
	otherReply := soaTestFrame(t, soaTestPeer, soaTestClient, 53, 20123, soaTestWire(t, other))
	answer := reply.Answer[0]
	reply.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: "unrelated.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: []string{"private-unrelated-value"},
	}, answer}
	reply.SetEdns0(1232, true)
	q, r := soaTestFrames(t, request, reply)
	path := soaTestSave(t, soaTestPCAP(t, true, q, otherReply, r))
	snapshot, err := LoadSOATimerSnapshot(path, "PRIVATE-ZONE.EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"refresh_seconds": int64(0),
		"retry_seconds":   int64(4294967295),
		"expire_seconds":  int64(1209600),
		"observed_at":     "2026-12-11T12:34:58.123456789Z",
	}
	for _, peer := range []netip.Addr{soaTestPeer, netip.MustParseAddr("::ffff:198.51.100.53")} {
		got := snapshot.Lookup(peer)
		if !maps.Equal(got, want) {
			t.Fatalf("Lookup(%v) = %#v, want %#v", peer, got, want)
		}
		got["refresh_seconds"] = -1
	}
	for _, peer := range []netip.Addr{{}, soaTestClient, netip.MustParseAddr("198.51.100.54"), netip.IPv6Loopback()} {
		if got := snapshot.Lookup(peer); got != nil {
			t.Errorf("Lookup(%v) = %#v, want nil", peer, got)
		}
	}
	for _, tc := range []struct {
		name string
		opts []byte
	}{
		{name: "NOP and EOL options", opts: []byte{1, 1, 1, 0}},
		{name: "Router Alert option", opts: []byte{0x94, 0x04, 0x00, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withOpts := append(bytes.Clone(r[:34]), tc.opts...)
			withOpts = append(withOpts, r[34:]...)
			withOpts[14] = 0x46
			binary.BigEndian.PutUint16(withOpts[16:], binary.BigEndian.Uint16(r[16:])+4)
			optPath := soaTestSave(t, soaTestPCAP(t, true, q, withOpts))
			optSnap, err := LoadSOATimerSnapshot(optPath, soaTestZone)
			if err != nil {
				t.Fatalf("LoadSOATimerSnapshot with valid options failed: %v", err)
			}
			wantOpts := maps.Clone(want)
			wantOpts["observed_at"] = "2026-12-11T12:34:57.123456789Z"
			if got := optSnap.Lookup(soaTestPeer); !maps.Equal(got, wantOpts) {
				t.Fatalf("Lookup(%v) with options = %#v, want %#v", soaTestPeer, got, wantOpts)
			}
		})
	}
}

func TestSOATimerSnapshotRejectsUnusableExchange(t *testing.T) {
	type packets func(*testing.T, *dns.Msg, *dns.Msg) [][]byte
	replyChange := func(apply func(*dns.Msg)) packets {
		return func(t *testing.T, request, reply *dns.Msg) [][]byte {
			apply(reply)
			q, r := soaTestFrames(t, request, reply)
			return [][]byte{q, r}
		}
	}
	frameChange := func(apply func([]byte)) packets {
		return func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			apply(r)
			return [][]byte{q, r}
		}
	}
	optionChange := func(opts []byte) packets {
		return func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			withOpts := append(bytes.Clone(r[:34]), opts...)
			withOpts = append(withOpts, r[34:]...)
			withOpts[14] = 0x46
			binary.BigEndian.PutUint16(withOpts[16:], binary.BigEndian.Uint16(r[16:])+4)
			return [][]byte{q, withOpts}
		}
	}
	exchangeAddrs := func(client, peer netip.Addr) packets {
		return func(t *testing.T, request, reply *dns.Msg) [][]byte {
			return [][]byte{
				soaTestFrame(t, client, peer, 20123, 53, soaTestWire(t, request)),
				soaTestFrame(t, peer, client, 53, 20123, soaTestWire(t, reply)),
			}
		}
	}
	tupleChange := func(src, dst netip.Addr, srcPort, dstPort uint16) packets {
		return func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, _ := soaTestFrames(t, request, reply)
			return [][]byte{q, soaTestFrame(t, src, dst, srcPort, dstPort, soaTestWire(t, reply))}
		}
	}
	cases := map[string]packets{
		"no query": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			_, r := soaTestFrames(t, request, reply)
			return [][]byte{r}
		},
		"reply before query": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			return [][]byte{r, q, r}
		},
		"duplicate reply": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			return [][]byte{q, r, r}
		},
		"duplicate query": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			return [][]byte{q, q, r}
		},
		"second measured peer": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			peer := netip.MustParseAddr("198.51.100.54")
			q2 := soaTestFrame(t, soaTestClient, peer, 20123, 53, soaTestWire(t, request))
			r2 := soaTestFrame(t, peer, soaTestClient, 53, 20123, soaTestWire(t, reply))
			return [][]byte{q, q2, r, r2}
		},
		"second query on measured peer": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, r := soaTestFrames(t, request, reply)
			request.Id++
			reply.Id++
			q2, r2 := soaTestFrames(t, request, reply)
			return [][]byte{q, r, q2, r2}
		},
		"wrong source IP":        tupleChange(netip.MustParseAddr("198.51.100.54"), soaTestClient, 53, 20123),
		"wrong destination IP":   tupleChange(soaTestPeer, netip.MustParseAddr("192.0.2.2"), 53, 20123),
		"wrong source port":      tupleChange(soaTestPeer, soaTestClient, 5353, 20123),
		"wrong destination port": tupleChange(soaTestPeer, soaTestClient, 53, 20124),
		"wrong id":               replyChange(func(reply *dns.Msg) { reply.Id++ }),
		"wrong name":             replyChange(func(reply *dns.Msg) { reply.Question[0].Name = "unrelated.example." }),
		"wrong type":             replyChange(func(reply *dns.Msg) { reply.Question[0].Qtype = dns.TypeA }),
		"wrong class":            replyChange(func(reply *dns.Msg) { reply.Question[0].Qclass = dns.ClassCHAOS }),
		"extra question":         replyChange(func(reply *dns.Msg) { reply.Question = append(reply.Question, reply.Question[0]) }),
		"missing question":       replyChange(func(reply *dns.Msg) { reply.Question = nil }),
		"QR clear":               replyChange(func(reply *dns.Msg) { reply.Response = false }),
		"AA clear":               replyChange(func(reply *dns.Msg) { reply.Authoritative = false }),
		"TC set":                 replyChange(func(reply *dns.Msg) { reply.Truncated = true }),
		"opcode":                 replyChange(func(reply *dns.Msg) { reply.Opcode = dns.OpcodeStatus }),
		"rcode":                  replyChange(func(reply *dns.Msg) { reply.Rcode = dns.RcodeNameError }),
		"extended rcode": replyChange(func(reply *dns.Msg) {
			reply.SetEdns0(1232, false)
			reply.Rcode = dns.RcodeBadVers
		}),
		"negative SOA":    replyChange(func(reply *dns.Msg) { reply.Ns, reply.Answer = reply.Answer, nil }),
		"wrong SOA class": replyChange(func(reply *dns.Msg) { reply.Answer[0].Header().Class = dns.ClassCHAOS }),
		"wrong SOA owner": replyChange(func(reply *dns.Msg) { reply.Answer[0].Header().Name = "child." + soaTestZone }),
		"duplicate SOA":   replyChange(func(reply *dns.Msg) { reply.Answer = append(reply.Answer, dns.Copy(reply.Answer[0])) }),
		"apex alias and SOA": replyChange(func(reply *dns.Msg) {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: soaTestZone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET},
				Target: "other.example.",
			})
		}),
		"IP length over capture": frameChange(func(frame []byte) { binary.BigEndian.PutUint16(frame[16:18], 65535) }),
		"UDP length over IP": frameChange(func(frame []byte) {
			size := binary.BigEndian.Uint16(frame[38:40])
			binary.BigEndian.PutUint16(frame[38:40], size+1)
		}),
		"UDP length under IP": frameChange(func(frame []byte) {
			size := binary.BigEndian.Uint16(frame[38:40])
			binary.BigEndian.PutUint16(frame[38:40], size-1)
		}),
		"fragmented":                      frameChange(func(frame []byte) { frame[20] |= 0x20 }),
		"malformed IPv4 option length 1":  optionChange([]byte{7, 1, 0, 0}),
		"malformed IPv4 option overflow":  optionChange([]byte{7, 8, 0, 0}),
		"nonzero padding after IPv4 EOL":  optionChange([]byte{0, 1, 0, 0}),
		"link-local unicast exchange":     exchangeAddrs(netip.MustParseAddr("169.254.10.2"), netip.MustParseAddr("169.254.10.53")),
		"loopback exchange":               exchangeAddrs(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.53")),
		"multicast peer exchange":         exchangeAddrs(soaTestClient, netip.MustParseAddr("224.0.0.251")),
		"truncated DNS":                   frameChange(func(frame []byte) { binary.BigEndian.PutUint16(frame[52:54], 2) }),
		"partial SOA fields": func(t *testing.T, request, reply *dns.Msg) [][]byte {
			q, _ := soaTestFrames(t, request, reply)
			wire := soaTestWire(t, reply)
			_, off, err := dns.UnpackDomainName(wire, 12)
			if err != nil {
				t.Fatal(err)
			}
			_, off, err = dns.UnpackDomainName(wire, off+4)
			if err != nil {
				t.Fatal(err)
			}
			rdlength := binary.BigEndian.Uint16(wire[off+8 : off+10])
			binary.BigEndian.PutUint16(wire[off+8:off+10], rdlength-4)
			return [][]byte{q, soaTestFrame(t, soaTestPeer, soaTestClient, 53, 20123, wire[:len(wire)-4])}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			request, reply := soaTestMessages()
			path := soaTestSave(t, soaTestPCAP(t, false, build(t, request, reply)...))
			if snapshot, err := LoadSOATimerSnapshot(path, soaTestZone); snapshot != nil || err == nil {
				t.Fatalf("load = %#v, %v, want nil and error", snapshot, err)
			}
		})
	}
}

func TestSOATimerSnapshotCaptureBoundsAndTimestamp(t *testing.T) {
	request, reply := soaTestMessages()
	q, r := soaTestFrames(t, request, reply)
	good := soaTestPCAP(t, false, q, r)
	invalid := map[string]func([]byte) []byte{
		"wrong link type":         func(b []byte) []byte { b[20] = 101; return b },
		"unsupported magic":       func(b []byte) []byte { b[0] = 0x1f; return b },
		"short header":            func(b []byte) []byte { return b[:20] },
		"short record":            func(b []byte) []byte { return b[:len(b)-1] },
		"trailing partial record": func(b []byte) []byte { return append(b, 0, 0, 0) },
		"missing record data":     func(b []byte) []byte { return append(b, b[24:40]...) },
		"snaplen truncation":      func(b []byte) []byte { binary.LittleEndian.PutUint32(b[36:40], uint32(len(q)+1)); return b },
		"false huge record": func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[16:20], ^uint32(0))
			binary.LittleEndian.PutUint32(b[32:36], ^uint32(0))
			binary.LittleEndian.PutUint32(b[36:40], ^uint32(0))
			return b
		},
		"file too large": func(_ []byte) []byte { return make([]byte, maxSOATimerSnapshotBytes+1) },
	}
	for name, apply := range invalid {
		t.Run(name, func(t *testing.T) {
			path := soaTestSave(t, apply(bytes.Clone(good)))
			if snapshot, err := LoadSOATimerSnapshot(path, soaTestZone); snapshot != nil || err == nil {
				t.Fatalf("load = %#v, %v, want nil and error", snapshot, err)
			}
		})
	}
	t.Run("big-endian microseconds", func(t *testing.T) {
		data := bytes.Clone(good)
		for _, field := range [][2]int{{0, 4}, {4, 6}, {6, 8}, {8, 12}, {12, 16}, {16, 20}, {20, 24}} {
			reverse := data[field[0]:field[1]]
			for i, j := 0, len(reverse)-1; i < j; i, j = i+1, j-1 {
				reverse[i], reverse[j] = reverse[j], reverse[i]
			}
		}
		for _, start := range []int{24, 40 + len(q)} {
			for off := start; off < start+16; off += 4 {
				binary.BigEndian.PutUint32(data[off:off+4], binary.LittleEndian.Uint32(data[off:off+4]))
			}
		}
		snapshot, err := LoadSOATimerSnapshot(soaTestSave(t, data), soaTestZone)
		if err != nil || snapshot.Lookup(soaTestPeer)["observed_at"] != "2026-12-11T12:34:57.123456Z" {
			t.Fatalf("lookup = %#v, %v", snapshot.Lookup(soaTestPeer), err)
		}
	})
	t.Run("unusable timestamp", func(t *testing.T) {
		data := bytes.Clone(good)
		responseFraction := 40 + len(q) + 4
		binary.LittleEndian.PutUint32(data[responseFraction:responseFraction+4], 1_000_000)
		snapshot, err := LoadSOATimerSnapshot(soaTestSave(t, data), soaTestZone)
		if got := snapshot.Lookup(soaTestPeer); err != nil || len(got) != 3 || got["observed_at"] != nil {
			t.Fatalf("lookup = %#v, %v", got, err)
		}
	})
}

func TestSOATimerSnapshotDisabledAndMissing(t *testing.T) {
	snapshot, err := LoadSOATimerSnapshot("", "")
	if snapshot != nil || err != nil || snapshot.Lookup(soaTestPeer) != nil {
		t.Fatalf("disabled load = %#v, %v", snapshot, err)
	}
	dir := t.TempDir()
	for _, input := range [][2]string{
		{"", soaTestZone},
		{dir, soaTestZone},
		{filepath.Join(dir, "missing.pcap"), soaTestZone},
		{dir, "*.private-zone.example"},
	} {
		if snapshot, err := LoadSOATimerSnapshot(input[0], input[1]); snapshot != nil || err == nil {
			t.Fatalf("load = %#v, %v, want nil and error", snapshot, err)
		}
	}
}
