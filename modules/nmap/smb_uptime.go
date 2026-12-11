package nmap

import (
	"time"

	gonmap "github.com/lair-framework/go-nmap"
)

const smbTimeScriptID = "smb2-time"

func measuredSMBUptime(host gonmap.Host) map[string]any {
	var response *gonmap.Script
	for i := range host.HostScripts {
		if host.HostScripts[i].Id == smbTimeScriptID {
			if response != nil {
				return nil
			}
			response = &host.HostScripts[i]
		}
	}

	// The stock hostrule uses smb.get_port, which requires an open TCP port and
	// permits an operator-specified smbport. Host XML gives no selected port.
	hasOpenTCP := false
	for _, port := range host.Ports {
		if port.Protocol != "tcp" {
			continue
		}
		open := port.PortId >= 1 && port.PortId <= 65535 && port.State.State == "open"
		hasOpenTCP = hasOpenTCP || open
		for i := range port.Scripts {
			if port.Scripts[i].Id == smbTimeScriptID {
				if !open || response != nil {
					return nil
				}
				response = &port.Scripts[i]
			}
		}
	}
	if !hasOpenTCP || response == nil || len(response.Elements) != 2 || len(response.Tables) != 0 {
		return nil
	}
	var currentDate, bootDate string
	for _, element := range response.Elements {
		switch element.Key {
		case "date":
			currentDate = element.Value
		case "start_date":
			bootDate = element.Value
		}
	}
	current, currentOK := parseSMBTime(currentDate)
	boot, bootOK := parseSMBTime(bootDate)
	if !currentOK || !bootOK || boot == 0 || current < boot {
		return nil
	}
	return map[string]any{"current_unix_s": current, "boot_unix_s": boot}
}

func parseSMBTime(value string) (int64, bool) {
	// smb2.lua truncates FILETIME to seconds before formatting. datetime.lua
	// formats the result in UTC, without a suffix when no offset is supplied.
	const layout = "2006-01-02T15:04:05"
	const filetimeEpoch = -11644473600
	if len(value) != len(layout) {
		return 0, false
	}
	timestamp, err := time.Parse(layout, value)
	if err != nil || timestamp.Format(layout) != value || timestamp.Unix() <= filetimeEpoch {
		return 0, false
	}
	return timestamp.Unix(), true
}
