package scribe

import (
	"slices"
	"strings"

	sdk "github.com/SiriusScan/scribe"
)

// moduleProtocols reports the transports a module's manifest hints name. A
// module without protocol hints is treated as TCP only, so nothing sends UDP
// unless a module asks for it.
func moduleProtocols(module Module) (tcp, udp bool) {
	protocols, _ := module.TargetHints["protocols"].([]any)
	for _, value := range protocols {
		name, _ := value.(string)
		tcp = tcp || strings.EqualFold(name, "tcp")
		udp = udp || strings.EqualFold(name, "udp")
	}
	return tcp || !udp, udp
}

// operatorUDPTarget returns the one UDP endpoint the saved profile names for
// a module on this host. Port discovery is TCP only, so UDP checks need it.
//
// It needs both endpoint_ip and endpoint_port: a check then sends to a single
// address and port the operator wrote down, however large the scan is. The
// state stays "open|filtered" because nothing has been observed yet; only the
// module's own reply can decide.
func operatorUDPTarget(module Module, args map[string]any, facts HostFacts, observed []sdk.Target) (sdk.Target, bool) {
	_, udp := moduleProtocols(module)
	ip, _ := args["endpoint_ip"].(string)
	port, _ := args["endpoint_port"].(int64)
	if !udp || ip == "" || ip != facts.IP || port < 1 || port > 65535 {
		return sdk.Target{}, false
	}
	if slices.ContainsFunc(observed, func(t sdk.Target) bool { return t.Protocol == "udp" && int64(t.Port) == port }) {
		return sdk.Target{}, false
	}
	target := sdk.Target{Host: ip, IP: ip, Port: uint16(port), Protocol: "udp", State: "open|filtered"}
	if name := strings.TrimSuffix(strings.TrimSpace(facts.Hostname), "."); name != "" {
		target.Host = name
		if target.Validate() != nil {
			target.Host = ip
		}
	}
	return target, target.Validate() == nil
}
