package nmap

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestSNMPEngineBootsCapture(t *testing.T) {
	xml, err := os.ReadFile("testdata/snmp-info.xml")
	if err != nil {
		t.Fatal(err)
	}
	for _, requested := range [][]string{nil, {"port_states"}, {"snmp_engine_boots"}} {
		t.Run(fmt.Sprint(requested), func(t *testing.T) {
			ctx := WithHostInputCapture(context.Background(), requested)
			if _, err := ParseScanOutput(ctx, string(xml)); err != nil {
				t.Fatal(err)
			}
			got, present := MeasuredHostInputs(ctx)["snmp_engine_boots"]
			if len(requested) == 1 && requested[0] == "snmp_engine_boots" {
				want := map[string]any{"engine_boots": 6}
				if !reflect.DeepEqual(got, want) || len(MeasuredHostInputs(ctx)) != 1 {
					t.Fatalf("measurements = %v, want only %v", MeasuredHostInputs(ctx), want)
				}
			} else if present {
				t.Fatalf("unexpected measurement %v", got)
			}
		})
	}
}

func TestSNMPEngineBootsEvidence(t *testing.T) {
	const six = `<elem key="snmpEngineBoots">6</elem>`
	const zero = `<elem key="snmpEngineBoots">0</elem>`
	const max = `<elem key="snmpEngineBoots">2147483647</elem>`
	const engineA = `<elem key="engineIDData">02:00:00:00:00:01</elem>`
	const engineB = `<elem key="engineIDData">02:00:00:00:00:02</elem>`
	const textOnly = `<script id="snmp-info" output="snmpEngineBoots: 6"/>`
	script := func(body string) string {
		return `<script id="snmp-info" output="SNMPv3 response">` + body + `</script>`
	}
	port := func(protocol string, number int, state, service, scripts string) string {
		return fmt.Sprintf(`<port protocol="%s" portid="%d"><state state="%s"/><service name="%s"/>%s</port>`, protocol, number, state, service, scripts)
	}
	udp := func(body string) string { return port("udp", 161, "open", "", body) }
	valid := udp(script(six + engineA))
	for _, tc := range []struct {
		name, ports, hostScripts string
		want                     int // -1 means no measurement.
	}{
		{name: "open UDP 161", ports: valid, want: 6},
		{name: "open|filtered with response", ports: port("udp", 161, "open|filtered", "", script(zero)), want: 0},
		{name: "custom SNMP port", ports: port("udp", 1161, "open", "snmp", script(max)), want: 2147483647},
		{name: "only one contributing UDP port", ports: valid + port("udp", 1161, "open", "snmp", ""), want: 6},
		{name: "filtered", ports: port("udp", 161, "filtered", "snmp", script(six)), want: -1},
		{name: "closed", ports: port("udp", 161, "closed", "snmp", script(six)), want: -1},
		{name: "open|filtered without response", ports: port("udp", 161, "open|filtered", "snmp", ""), want: -1},
		{name: "service name alone", ports: udp(`<script id="other">` + six + `</script>`), want: -1},
		{name: "unknown service on custom port", ports: port("udp", 1161, "open", "", script(six)), want: -1},
		{name: "missing state", ports: port("udp", 161, "", "snmp", script(six)), want: -1},
		{name: "TCP impostor", ports: port("tcp", 161, "open", "snmp", script(six)), want: -1},
		{name: "zero port", ports: port("udp", 0, "open", "snmp", script(six)), want: -1},
		{name: "port out of range", ports: port("udp", 65536, "open", "snmp", script(six)), want: -1},
		{name: "host script", ports: udp(""), hostScripts: script(six), want: -1},
		{name: "host script alongside port script", ports: valid, hostScripts: script(six), want: -1},
		{name: "text only", ports: udp(textOnly), want: -1},
		{name: "missing boots", ports: udp(script(engineA)), want: -1},
		{name: "nested table", ports: udp(script(`<table>` + six + `</table>`)), want: -1},
		{name: "flat and nested engine", ports: udp(script(six + `<table>` + zero + `</table>`)), want: -1},
		{name: "duplicate count", ports: udp(script(six + six)), want: -1},
		{name: "conflicting count", ports: udp(script(six + zero)), want: -1},
		{name: "conflicting IDs", ports: udp(script(six + engineA + engineB)), want: -1},
		{name: "duplicate scripts on a port", ports: udp(script(six) + script(six)), want: -1},
		{name: "duplicate port records", ports: valid + valid, want: -1},
		{name: "two ports with same output", ports: valid + port("udp", 1161, "open", "snmp", script(six+engineA)), want: -1},
		{name: "two engines", ports: valid + port("udp", 1161, "open|filtered", "snmp", script(six+engineB)), want: -1},
		{name: "two ports with different counts", ports: valid + port("udp", 1161, "open", "snmp", script(zero)), want: -1},
		{name: "valid result alongside text-only data", ports: valid + port("udp", 1161, "open", "snmp", textOnly), want: -1},
		{name: "valid result alongside a TCP impostor", ports: valid + port("tcp", 161, "open", "snmp", script(six)), want: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSNMPEngineBootsXML(t, `<host><ports>`+tc.ports+`</ports><hostscript>`+tc.hostScripts+`</hostscript></host>`, tc.want)
		})
	}

	for _, value := range strings.Split("|-1|+6|1.5|1e3|0x6| 6|6 |6&#xa;|2147483648|999999999999999999999|unknown", "|") {
		t.Run("invalid "+value, func(t *testing.T) {
			assertSNMPEngineBootsXML(t, `<host><ports>`+udp(script(`<elem key="snmpEngineBoots">`+value+`</elem>`))+`</ports></host>`, -1)
		})
	}
	t.Run("second host supplies no evidence for first host", func(t *testing.T) {
		assertSNMPEngineBootsXML(t, `<host><address addr="192.0.2.1" addrtype="ipv4"/></host><host><ports>`+valid+`</ports></host>`, -1)
	})
}

func assertSNMPEngineBootsXML(t *testing.T, hosts string, want int) {
	t.Helper()
	ctx := WithHostInputCapture(context.Background(), []string{"snmp_engine_boots"})
	if _, err := ParseScanOutput(ctx, "<nmaprun>"+hosts+"</nmaprun>"); err != nil {
		t.Fatal(err)
	}
	var expected any
	if want >= 0 {
		expected = map[string]any{"engine_boots": want}
	}
	if got := MeasuredHostInputs(ctx)["snmp_engine_boots"]; !reflect.DeepEqual(got, expected) {
		t.Fatalf("snmp_engine_boots = %v, want %v", got, expected)
	}
}
