package nmap

import (
	"net"
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

// indexMembership consumes only validated parsePortStates output and keeps
// the named ports eligible for Nmap's numeric reverse index.
func indexMembership(states map[string]any) map[string]any {
	portsByProtocol := make(map[string][]string)
	for _, value := range states["rows"].([]any) {
		row := value.(map[string]any)
		protocol := row["protocol"].(string)
		if (protocol == "tcp" || protocol == "udp") && (row["state"] == "open" || row["state"] == "open|filtered") {
			portsByProtocol[protocol] = append(portsByProtocol[protocol], row["ports"].(string))
		}
	}
	rows := []any{}
	for _, protocol := range []string{"tcp", "udp"} {
		if ports := portsByProtocol[protocol]; len(ports) > 0 {
			rows = append(rows, map[string]any{"protocol": protocol, "ports": strings.Join(ports, ",")})
		}
	}
	return map[string]any{"complete": states["complete"], "rows": rows}
}

// measuredMAC returns one individual 48-bit address from this host's Nmap
// XML. Multiple different addresses make a single group assignment ambiguous.
func measuredMAC(host gonmap.Host) string {
	var address string
	for _, field := range host.Addresses {
		if field.AddrType != "mac" {
			continue
		}
		mac, err := net.ParseMAC(field.Addr)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || [6]byte(mac) == [6]byte{} {
			return ""
		}
		next := mac.String()
		if address != "" && next != address {
			return ""
		}
		address = next
	}
	return address
}
