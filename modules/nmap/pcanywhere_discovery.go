package nmap

import (
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

func extractPcAnywhereDiscovery(ports []gonmap.Port, raw []byte) map[string]any {
	const protocol, portID = "udp", 5632
	if !hasUniquePortService(string(raw), protocol, portID) {
		return nil
	}

	var endpoint *gonmap.Port
	for i := range ports {
		port := &ports[i]
		if port.Protocol != protocol || port.PortId != portID {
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
	service := endpoint.Service
	if service.Method != "probed" || service.Conf != 10 || service.Tunnel != "" ||
		service.Name != "pc-anywhere" || service.Product != "Symantec pcAnywhere" {
		return nil
	}

	// Nmap trims an empty capture to "Servername:". The captured value is
	// responder-controlled and is discarded after validating the marker.
	serverName, hasPrefix := strings.CutPrefix(service.ExtraInfo, "Servername: ")
	if service.ExtraInfo != "Servername:" && (!hasPrefix || strings.TrimSpace(serverName) == "") {
		return nil
	}
	return map[string]any{"pcanywhere_responder": true}
}
