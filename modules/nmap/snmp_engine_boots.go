package nmap

import (
	"strconv"

	gonmap "github.com/lair-framework/go-nmap"
)

func measuredSNMPEngineBoots(host gonmap.Host) map[string]any {
	const scriptID = "snmp-info"
	for _, script := range host.HostScripts {
		if script.Id == scriptID {
			return nil
		}
	}

	var response *gonmap.Script
	for _, port := range host.Ports {
		for i := range port.Scripts {
			script := &port.Scripts[i]
			if script.Id != scriptID {
				continue
			}
			// The stock version portrule matches UDP port 161 or the
			// service snmp in either of these states. The structured
			// result supplies the evidence on an open|filtered port.
			if response != nil || port.Protocol != "udp" || port.PortId < 1 || port.PortId > 65535 ||
				(port.PortId != 161 && port.Service.Name != "snmp") ||
				(port.State.State != "open" && port.State.State != "open|filtered") {
				return nil
			}
			response = script
		}
	}
	if response == nil || len(response.Tables) != 0 {
		return nil
	}

	seen := make(map[string]bool)
	var bootsText string
	for _, elem := range response.Elements {
		if seen[elem.Key] {
			return nil
		}
		seen[elem.Key] = true
		if elem.Key == "snmpEngineBoots" {
			bootsText = elem.Value
		}
	}

	// RFC 3414 §2.4 bounds the USM field to 0..2147483647, including
	// the latched maximum described in §2.2.2.
	boots, err := strconv.ParseUint(bootsText, 10, 31)
	if err != nil {
		return nil
	}
	return map[string]any{"engine_boots": int(boots)}
}
