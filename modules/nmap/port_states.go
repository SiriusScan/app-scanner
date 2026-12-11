package nmap

import (
	"encoding/xml"
	"slices"
	"strconv"
	"strings"
)

type xmlPortStates struct {
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		ID       string `xml:"portid,attr"`
		State    struct {
			Name string `xml:"state,attr"`
		} `xml:"state"`
	} `xml:"port"`
	Groups []struct {
		State   string `xml:"state,attr"`
		Count   int    `xml:"count,attr"`
		Reasons []struct {
			Protocol string `xml:"proto,attr"`
			Ports    string `xml:"ports,attr"`
			Count    int    `xml:"count,attr"`
		} `xml:"extrareasons"`
	} `xml:"extraports"`
}

type interval struct{ first, last int }

func portNumber(s string) (int, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	return int(n), err == nil && strconv.FormatUint(n, 10) == s
}

// Nmap emits an ordered list of disjoint ranges in each extrareasons entry.
func measuredRanges(s string, count int) ([]interval, bool) {
	if count <= 0 || count > 65536 {
		return nil, false
	}
	var out []interval
	last := -1
	for item := range strings.SplitSeq(s, ",") {
		start, end, ranged := strings.Cut(item, "-")
		a, ok := portNumber(start)
		if !ok || a <= last {
			return nil, false
		}
		b := a
		if ranged {
			b, ok = portNumber(end)
			if !ok || b < a {
				return nil, false
			}
		}
		count -= b - a + 1
		if count < 0 {
			return nil, false
		}
		out = append(out, interval{a, b})
		last = b
	}
	return out, count == 0
}

var measuredProtocols = []string{"tcp", "udp", "sctp"}
var measuredStates = []string{"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}

type portMembership map[string]*[65536]byte

// A byte per measured port avoids expanding large ranges into SDK argument
// objects. A port can belong to exactly one state within its protocol.
func (m portMembership) add(proto, state string, ranges []interval) bool {
	index := slices.Index(measuredStates, state)
	if !slices.Contains(measuredProtocols, proto) || index < 0 {
		return false
	}
	if m[proto] == nil {
		m[proto] = new([65536]byte)
	}
	values := m[proto]
	for _, r := range ranges {
		for n := r.first; n <= r.last; n++ {
			if values[n] != 0 {
				return false
			}
			values[n] = byte(index + 1)
		}
	}
	return true
}

// Keep aggregate CSV data within the catalog port-state observation's input
// budget before converting Go values to Lua.
const maxPortStateCSVBytes = 64 << 10

func (m portMembership) rows(indexOnly bool) []any {
	rows := []any{}
	bytes := 0
	for _, proto := range measuredProtocols {
		values := m[proto]
		if values == nil || (indexOnly && proto == "sctp") {
			continue
		}
		parts := make([][]string, len(measuredStates))
		for n := 0; n < len(values); n++ {
			tag := values[n]
			if tag == 0 || (indexOnly && measuredStates[tag-1] != "open" && measuredStates[tag-1] != "open|filtered") {
				continue
			}
			first := n
			for n+1 < len(values) && values[n+1] == tag {
				n++
			}
			s := strconv.Itoa(first)
			if n != first {
				s += "-" + strconv.Itoa(n)
			}
			bytes += len(s)
			if len(parts[tag-1]) > 0 {
				bytes++ // comma
			}
			if bytes > maxPortStateCSVBytes {
				return nil
			}
			parts[tag-1] = append(parts[tag-1], s)
		}
		for i, items := range parts {
			if len(items) > 0 {
				rows = append(rows, map[string]any{"protocol": proto, "state": measuredStates[i], "ports": strings.Join(items, ",")})
			}
		}
	}
	return rows
}

func parsePortMembership(output string) (portMembership, bool) {
	var report struct {
		Hosts []struct {
			Ports *xmlPortStates `xml:"ports"`
		} `xml:"host"`
	}
	if xml.Unmarshal([]byte(output), &report) != nil || len(report.Hosts) == 0 || report.Hosts[0].Ports == nil {
		return nil, false
	}
	ports := report.Hosts[0].Ports
	if len(ports.Ports) == 0 && len(ports.Groups) == 0 {
		return nil, false
	}
	membership := portMembership{}
	for _, p := range ports.Ports {
		n, ok := portNumber(p.ID)
		if !ok || !membership.add(p.Protocol, p.State.Name, []interval{{n, n}}) {
			return nil, false
		}
	}
	complete := true
	for _, g := range ports.Groups {
		if g.Count <= 0 || !slices.Contains(measuredStates, g.State) {
			return nil, false
		}
		named := 0
		for _, r := range g.Reasons {
			if r.Ports == "" || r.Protocol == "" {
				complete = false
				continue
			}
			ranges, ok := measuredRanges(r.Ports, r.Count)
			if !ok || !membership.add(r.Protocol, g.State, ranges) {
				return nil, false
			}
			named += r.Count
		}
		if named > g.Count {
			return nil, false
		}
		if named < g.Count {
			complete = false
		}
	}
	return membership, complete
}
