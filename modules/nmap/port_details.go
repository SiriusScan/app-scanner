package nmap

import (
	"strings"
	"sync"

	"github.com/lair-framework/go-nmap"
)

// PortDetail carries per-port facts from nmap's XML that sirius.Port has no
// field for: the service tunnel (TLS) and the reported CPEs. It is kept in a
// bounded side table so the go-api transport types stay unchanged.
type PortDetail struct {
	Port     int
	Protocol string
	Tunnel   string
	CPEs     []string
}

// TLS reports whether the endpoint speaks TLS: nmap's ssl tunnel, or a
// service name of https or ssl/<proto>.
func (d PortDetail) TLS(serviceName string) bool {
	name := strings.ToLower(strings.TrimSpace(serviceName))
	return strings.EqualFold(strings.TrimSpace(d.Tunnel), "ssl") || name == "https" || strings.HasPrefix(name, "ssl/")
}

const maxPortDetailHosts = 1024

var portDetails = struct {
	sync.Mutex
	byIP map[string][]PortDetail
}{byIP: map[string][]PortDetail{}}

func portDetailFor(port nmap.Port) PortDetail {
	detail := PortDetail{Port: port.PortId, Protocol: strings.ToLower(strings.TrimSpace(port.Protocol)), Tunnel: strings.TrimSpace(port.Service.Tunnel)}
	for _, cpe := range port.Service.CPEs {
		if value := strings.TrimSpace(string(cpe)); value != "" {
			detail.CPEs = append(detail.CPEs, value)
		}
	}
	return detail
}

func recordPortDetails(ip string, details []PortDetail) {
	if ip == "" {
		return
	}
	portDetails.Lock()
	defer portDetails.Unlock()
	if _, exists := portDetails.byIP[ip]; !exists && len(portDetails.byIP) >= maxPortDetailHosts {
		// Unclaimed entries are only a cache; drop one arbitrary entry.
		for key := range portDetails.byIP {
			delete(portDetails.byIP, key)
			break
		}
	}
	portDetails.byIP[ip] = details
}

// TakePortDetails returns and forgets the details recorded by the most
// recent parse of nmap output for ip.
func TakePortDetails(ip string) []PortDetail {
	portDetails.Lock()
	defer portDetails.Unlock()
	details := portDetails.byIP[ip]
	delete(portDetails.byIP, ip)
	return details
}
