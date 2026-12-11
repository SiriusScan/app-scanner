package nmap

import (
	"context"
	"encoding/xml"
	"slices"
	"sync"
)

type hostInputKey struct{}

type hostInputCapture struct {
	requested []string
	mu        sync.Mutex
	inputs    map[string]any
}

// WithHostInputCapture enables extraction of the selected host measurements
// from this Nmap invocation. Each host has a separate context.
func WithHostInputCapture(ctx context.Context, requested []string) context.Context {
	return context.WithValue(ctx, hostInputKey{}, &hostInputCapture{
		requested: slices.Clone(requested),
	})
}

// MeasuredHostInputs returns the immutable measurements from this invocation.
func MeasuredHostInputs(ctx context.Context) map[string]any {
	capture := hostCaptureFrom(ctx)
	if capture == nil {
		return nil
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.inputs
}

func hostCaptureFrom(ctx context.Context) *hostInputCapture {
	if ctx == nil {
		return nil
	}
	capture, _ := ctx.Value(hostInputKey{}).(*hostInputCapture)
	return capture
}

func (capture *hostInputCapture) collect(rawXML string, report nmapXMLHost) {
	host := report.Host
	inputs := make(map[string]any)
	wantStates := slices.Contains(capture.requested, "port_states")
	wantIndex := slices.Contains(capture.requested, "port_index")
	if wantStates || wantIndex {
		// go-nmap omits the named ports in compressed extrareasons.
		if members, complete := parsePortMembership(rawXML); members != nil {
			if wantStates {
				if rows := members.rows(false); rows != nil {
					inputs["port_states"] = map[string]any{"complete": complete, "rows": rows}
				}
			}
			if wantIndex {
				if rows := members.rows(true); rows != nil {
					inputs["port_index"] = indexMembership(rows, complete)
				} else {
					inputs["port_index"] = map[string]any{"input_limit": true}
				}
			}
		}
	}
	if slices.Contains(capture.requested, "clock_samples") {
		if samples := measuredClockSamples(host); samples != nil {
			inputs["clock_samples"] = samples
		}
	}
	if slices.Contains(capture.requested, "smb_uptime") {
		if times := measuredSMBUptime(host); times != nil {
			inputs["smb_uptime"] = times
		}
	}
	if slices.Contains(capture.requested, "snmp_engine_boots") {
		if boots := measuredSNMPEngineBoots(host); boots != nil {
			inputs["snmp_engine_boots"] = boots
		}
	}
	if slices.Contains(capture.requested, "xdmcp_willingness") && hasUniquePortService(rawXML, "udp", 177) {
		if willingness := measuredXDMCPWillingness(host); willingness != nil {
			inputs["xdmcp_willingness"] = willingness
		}
	}
	if slices.Contains(capture.requested, "db2_discovery") && hasUniquePortService(rawXML, "udp", 523) {
		if discovery := measuredDB2Discovery(host); discovery != nil {
			inputs["db2_discovery"] = discovery
		}
	}
	if slices.Contains(capture.requested, "pcanywhere_discovery") {
		if discovery := extractPcAnywhereDiscovery(host.Ports, []byte(rawXML)); discovery != nil {
			inputs["pcanywhere_discovery"] = discovery
		}
	}
	if slices.Contains(capture.requested, "pc_duo_discovery") {
		if discovery := extractPcDuoDiscovery(host.Ports, []byte(rawXML)); discovery != nil {
			inputs["pc_duo_discovery"] = discovery
		}
	}
	if slices.Contains(capture.requested, "sybase_discovery") {
		if discovery := extractSybaseDiscovery(host.Ports, []byte(rawXML)); discovery != nil {
			inputs["sybase_discovery"] = discovery
		}
	}
	if slices.Contains(capture.requested, "trace_hops") {
		if trace := report.measuredTraceHops(); trace != nil {
			inputs["trace_hops"] = trace
		}
	}
	if slices.Contains(capture.requested, "mac_groups") {
		if mac := measuredMAC(host); mac != "" {
			inputs["mac_groups"] = mac
		}
	}
	capture.replaceInputs(inputs)
}

func (capture *hostInputCapture) replaceInputs(inputs map[string]any) {
	capture.mu.Lock()
	capture.inputs = inputs
	capture.mu.Unlock()
}

func hasUniquePortService(rawXML, protocol string, portID int) bool {
	var report struct {
		Hosts []struct {
			Ports []struct {
				Protocol string     `xml:"protocol,attr"`
				PortID   int        `xml:"portid,attr"`
				States   []struct{} `xml:"state"`
				Services []struct{} `xml:"service"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if xml.Unmarshal([]byte(rawXML), &report) != nil || len(report.Hosts) == 0 {
		return false
	}
	matched := 0
	for _, port := range report.Hosts[0].Ports {
		if port.Protocol == protocol && port.PortID == portID {
			matched++
			if matched > 1 || len(port.States) != 1 || len(port.Services) != 1 {
				return false
			}
		}
	}
	return matched == 1
}
