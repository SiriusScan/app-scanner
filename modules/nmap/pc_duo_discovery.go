package nmap

import (
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

func extractPcDuoDiscovery(ports []gonmap.Port, raw []byte) map[string]any {
	roles := [...]struct {
		portID                     int
		name, product, observation string
	}{
		{1505, "pc-duo", "Vector PC-Duo", "pc_duo_host_responder"},
		{2303, "pc-duo-gw", "Vector PC-Duo Gateway Server", "pc_duo_gateway_responder"},
	}

	rawXML := string(raw)
	var discovery map[string]any
	for _, role := range roles {
		if hasUniquePortService(rawXML, "udp", role.portID) &&
			hasPcDuoResponder(ports, role.portID, role.name, role.product) {
			if discovery == nil {
				discovery = make(map[string]any, len(roles))
			}
			discovery[role.observation] = true
		}
	}
	return discovery
}

func hasPcDuoResponder(ports []gonmap.Port, portID int, name, product string) bool {
	var endpoint *gonmap.Port
	for i := range ports {
		port := &ports[i]
		if port.Protocol != "udp" || port.PortId != portID {
			continue
		}
		if endpoint != nil {
			return false
		}
		endpoint = port
	}
	if endpoint == nil || endpoint.State.State != "open" {
		return false
	}
	service := endpoint.Service
	if service.Method != "probed" || service.Conf != 10 || service.Tunnel != "" ||
		service.Name != name || service.Product != product {
		return false
	}

	// Nmap trims an empty capture to "Servername:". Discard captured names
	// after validating the marker.
	serverName, hasPrefix := strings.CutPrefix(service.ExtraInfo, "Servername: ")
	return service.ExtraInfo == "Servername:" || (hasPrefix && strings.TrimSpace(serverName) != "")
}
