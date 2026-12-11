package nmap

import (
	"strings"

	gonmap "github.com/lair-framework/go-nmap"
)

func measuredXDMCPWillingness(host gonmap.Host) map[string]any {
	var endpoint *gonmap.Port
	for i := range host.Ports {
		port := &host.Ports[i]
		if port.Protocol != "udp" || port.PortId != 177 {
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
	if service.Method != "probed" || service.Conf != 10 || service.Name != "xdmcp" ||
		service.Product != "XDMCP" || service.Tunnel != "" {
		return nil
	}

	// The stock XDMCP signatures put a fixed opcode marker before the
	// captured status. Status text is controlled by the responder.
	// Nmap's template renderer trims trailing whitespace and commas, leaving
	// "willing; status:" or "unwilling; status:" when the status trims empty.
	if service.ExtraInfo == "willing; status:" {
		return map[string]any{"willing": true}
	}
	if service.ExtraInfo == "unwilling; status:" {
		return map[string]any{"willing": false}
	}
	if status, ok := strings.CutPrefix(service.ExtraInfo, "willing; status: "); ok && strings.TrimSpace(status) != "" {
		return map[string]any{"willing": true}
	}
	if status, ok := strings.CutPrefix(service.ExtraInfo, "unwilling; status: "); ok && strings.TrimSpace(status) != "" {
		return map[string]any{"willing": false}
	}
	return nil
}
