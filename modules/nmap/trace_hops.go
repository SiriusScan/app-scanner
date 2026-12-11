package nmap

import (
	"encoding/xml"
	"net/netip"
	"strconv"

	gonmap "github.com/lair-framework/go-nmap"
)

const (
	maxTraceTTL       = 30 // Nmap traceroute.cc MAX_TTL
	maxTraceAddresses = 64
)

type nmapXMLHost struct {
	gonmap.Host
	// The renderer uses "--" for an unavailable RTT. go-nmap binds RTT to a
	// float, so shadow its trace field even when no module requests trace_hops.
	Trace *nmapXMLTrace `xml:"trace"`
}

type nmapXMLTrace struct {
	present bool
	invalid bool
	lastTTL int
	hops    [maxTraceTTL + 1]traceHop
}

type traceHop struct {
	present bool
	address netip.Addr
}

func (trace *nmapXMLTrace) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	if trace.present {
		trace.invalid = true
		return d.Skip()
	}
	trace.present = true
	for {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch item := token.(type) {
		case xml.EndElement:
			return nil
		case xml.StartElement:
			trace.recordHop(item)
			if err := d.Skip(); err != nil {
				return err
			}
			if trace.invalid {
				return d.Skip()
			}
		}
	}
}

func (trace *nmapXMLTrace) recordHop(item xml.StartElement) {
	if item.Name != (xml.Name{Local: "hop"}) {
		trace.invalid = true
		return
	}
	var ttlText, literal string
	for _, attr := range item.Attr {
		switch attr.Name {
		case xml.Name{Local: "ttl"}:
			ttlText = attr.Value
		case xml.Name{Local: "ipaddr"}:
			literal = attr.Value
		}
	}
	ttl, err := strconv.Atoi(ttlText)
	if err != nil || ttl < 1 || ttl > maxTraceTTL || trace.hops[ttl].present {
		trace.invalid = true
		return
	}
	addr := traceIP(literal)
	if literal != "" && !addr.IsValid() {
		trace.invalid = true
		return
	}
	trace.hops[ttl] = traceHop{present: true, address: addr}
	trace.lastTTL = max(trace.lastTTL, ttl)
}

func traceIP(literal string) netip.Addr {
	if len(literal) > 45 {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(literal)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}
	}
	return addr
}

func (report nmapXMLHost) measuredTraceHops() map[string]any {
	trace := report.Trace
	if trace == nil || trace.invalid || trace.lastTTL == 0 ||
		len(report.Addresses) > maxTraceAddresses {
		return nil
	}

	var primary netip.Addr
	aliases := make(map[netip.Addr]bool, len(report.Addresses))
	for _, address := range report.Addresses {
		if address.AddrType != "ipv4" && address.AddrType != "ipv6" {
			continue
		}
		addr := traceIP(address.Addr)
		if !addr.IsValid() {
			return nil
		}
		if !primary.IsValid() {
			primary = addr
		}
		aliases[addr] = true
	}
	if !primary.IsValid() {
		return nil
	}
	reached := trace.hops[trace.lastTTL].address == primary
	responses := 0
	distinct := make(map[netip.Addr]bool, trace.lastTTL)
	for ttl := 1; ttl <= trace.lastTTL; ttl++ {
		hop := trace.hops[ttl]
		if !hop.address.IsValid() {
			continue
		}
		if hop.address == primary && ttl != trace.lastTTL {
			return nil // Nmap trims the trace at the target's TTL.
		}
		responses++
		distinct[hop.address] = true
	}
	for alias := range aliases {
		delete(distinct, alias)
	}
	if len(distinct) == 0 && !reached {
		return nil
	}
	return map[string]any{
		"count":    len(distinct),
		"complete": reached && responses == trace.lastTTL,
	}
}
