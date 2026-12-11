package nmap

import (
	"strconv"
	"strings"
	"time"

	gonmap "github.com/lair-framework/go-nmap"
)

// These two contributors emit a UTC date and the whole-second difference
// between that date and their own scanner reference. Nmap may serialize the
// Lua number with a trailing ".0", including for a negative difference.
func pairedClockDelta(script gonmap.Script) (int64, bool) {
	if len(script.Elements) != 2 || len(script.Tables) != 0 {
		return 0, false
	}
	var date, delta string
	for _, e := range script.Elements {
		switch e.Key {
		case "date":
			date = e.Value
		case "delta":
			delta = strings.TrimSuffix(e.Value, ".0")
		}
	}
	peer, err := time.Parse(time.RFC3339, date)
	if err != nil || peer.Year() < 1 ||
		(date != peer.UTC().Format("2006-01-02T15:04:05+00:00") && date != peer.UTC().Format(time.RFC3339)) {
		return 0, false
	}
	seconds, err := strconv.ParseInt(delta, 10, 64)
	// The delta must pair two timestamps in the supported years 0001..9999.
	const minUnix, maxUnix = int64(-62135596800), int64(253402300799)
	if err != nil || seconds < peer.Unix()-maxUnix || seconds > peer.Unix()-minUnix {
		return 0, false
	}
	return seconds, true
}

func measuredClockSamples(host gonmap.Host) map[string]any {
	type contributor struct {
		port int
		id   string
	}
	const maxSamples = 256
	seen := make(map[contributor]bool)
	var samples []any
	for _, port := range host.Ports {
		if port.Protocol != "tcp" || port.PortId < 1 || port.PortId > 65535 {
			continue
		}
		for _, script := range port.Scripts {
			if script.Id != "http-date" && script.Id != "ssl-date" {
				continue
			}
			if len(script.Elements) == 0 && len(script.Tables) == 0 {
				continue // A normal unsuccessful contributor can return text only.
			}
			seconds, ok := pairedClockDelta(script)
			key := contributor{port.PortId, script.Id}
			if !ok || seen[key] || len(samples) == maxSamples {
				return nil
			}
			seen[key] = true
			samples = append(samples, map[string]any{"port": port.PortId, "source": script.Id, "delta_seconds": seconds})
		}
	}
	if len(samples) == 0 {
		return nil
	}
	measurement := map[string]any{"samples": samples}
	if s := host.Times.SRTT; s != "" && s != "-1" {
		micros, err := strconv.ParseUint(s, 10, 31)
		if err != nil {
			return nil
		}
		measurement["srtt_us"] = int64(micros)
	}
	return measurement
}
