package nmap

import (
	"regexp"
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

// The DB2RETADDR match uses SQL0(\d)(\d\d)(\d+) and renders $1.$2.$3.
var db2DiscoveryRelease = regexp.MustCompile(`^[0-9]\.[0-9]{2}\.[0-9]+$`)

func measuredDB2Discovery(host gonmap.Host) map[string]any {
	var endpoint *gonmap.Port
	for i := range host.Ports {
		port := &host.Ports[i]
		if port.Protocol != "udp" || port.PortId != 523 {
			continue
		}
		if endpoint != nil {
			return nil
		}
		endpoint = port
	}
	if endpoint == nil || endpoint.State.State != "open" {
		return nil
	}

	// XML supplies service-detection provenance and the match's field
	// signature. It does not identify which probe sent the request.
	service := endpoint.Service
	if service.Method != "probed" || service.Conf != 10 || service.Tunnel != "" ||
		service.Name != "ibm-db2" || service.Product != "IBM DB2 Database Server" {
		return nil
	}
	// The discovery match supplies a server name as extra info. Nmap trims
	// trailing whitespace and commas after expanding templates, leaving
	// "Hostname:" when the captured hostname trims to empty. The version and
	// a versioned application CPE use the same capture groups, and Nmap
	// stores up to 78 rendered version bytes.
	serverName, ok := strings.CutPrefix(service.ExtraInfo, "Hostname: ")
	hasHostname := service.ExtraInfo == "Hostname:" || (ok && strings.TrimSpace(serverName) != "")
	if !hasHostname || len(service.Version) > 78 || !db2DiscoveryRelease.MatchString(service.Version) {
		return nil
	}
	// Nmap writes zero or more CPEs. A hardware or OS label can accompany
	// the service, while a contradictory application label invalidates it.
	const db2CPE = "cpe:/a:ibm:db2"
	for _, entry := range service.CPEs {
		cpe := string(entry)
		if strings.HasPrefix(cpe, "cpe:/o:") || strings.HasPrefix(cpe, "cpe:/h:") {
			continue
		}
		if cpe != db2CPE && cpe != db2CPE+":"+service.Version {
			return nil
		}
	}
	return map[string]any{"release": service.Version}
}
