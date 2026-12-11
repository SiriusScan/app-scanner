package nmap

import (
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

func extractSybaseDiscovery(ports []gonmap.Port, raw []byte) map[string]any {
	const protocol, portID = "udp", 2638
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
		service.Name != "sybaseanywhere" || service.Product != "Sybase SQL Anywhere" {
		return nil
	}

	// Nmap trims an empty capture to "Instance name:". The captured value is
	// responder-controlled and is discarded after validating the marker.
	instanceName, hasPrefix := strings.CutPrefix(service.ExtraInfo, "Instance name: ")
	if service.ExtraInfo != "Instance name:" && (!hasPrefix || strings.TrimSpace(instanceName) == "") {
		return nil
	}
	return map[string]any{"sql_anywhere_responder": true}
}
