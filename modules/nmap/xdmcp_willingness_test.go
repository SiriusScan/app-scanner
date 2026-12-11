package nmap

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestMeasuredXDMCPWillingnessHostInput(t *testing.T) {
	const key = "xdmcp_willingness"
	const evidence = `<host><address addr="192.0.2.43" addrtype="ipv4"/><ports><port protocol="udp" portid="177">` +
		`<state state="open" reason="udp-response" reason_ttl="64"/>` +
		`<service name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="unwilling; status: Denied"/>` +
		`</port></ports></host>`
	const otherHost = `<host><address addr="192.0.2.44" addrtype="ipv4"/></host>`
	const duplicateService = `<host><address addr="192.0.2.43" addrtype="ipv4"/><ports><port protocol="udp" portid="177">` +
		`<state state="open" reason="udp-response" reason_ttl="64"/>` +
		`<service name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="willing; status: Ready"/>` +
		`<service name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="unwilling; status: Denied"/>` +
		`</port></ports></host>`
	const duplicateState = `<host><address addr="192.0.2.43" addrtype="ipv4"/><ports><port protocol="udp" portid="177">` +
		`<state state="open" reason="udp-response" reason_ttl="64"/>` +
		`<state state="closed" reason="port-unreach" reason_ttl="64"/>` +
		`<service name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="willing; status: Ready"/>` +
		`</port></ports></host>`
	for _, tc := range []struct {
		name, hosts, wantIP string
		requested           []string
		want                map[string]any
	}{
		{name: "requested", hosts: evidence + otherHost, wantIP: "192.0.2.43", requested: []string{key}, want: map[string]any{"willing": false}},
		{name: "unrequested", hosts: evidence, wantIP: "192.0.2.43"},
		{name: "other host only", hosts: otherHost + evidence, wantIP: "192.0.2.44", requested: []string{key}},
		{name: "duplicate service element in same port row", hosts: duplicateService, wantIP: "192.0.2.43", requested: []string{key}},
		{name: "duplicate state element in same port row", hosts: duplicateState, wantIP: "192.0.2.43", requested: []string{key}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithHostInputCapture(context.Background(), tc.requested)
			host, err := ParseScanOutput(ctx, `<nmaprun>`+tc.hosts+`</nmaprun>`)
			if err != nil {
				t.Fatal(err)
			}
			if host.IP != tc.wantIP {
				t.Fatalf("parsed host IP = %q, want %q", host.IP, tc.wantIP)
			}
			got, present := MeasuredHostInputs(ctx)[key]
			if present != (tc.want != nil) || (present && !reflect.DeepEqual(got, tc.want)) {
				t.Fatalf("host input = %v (present: %t), want %v", got, present, tc.want)
			}
		})
	}
}

func TestMeasuredXDMCPWillingnessSavedXML(t *testing.T) {
	report, err := os.ReadFile("testdata/xdmcp-willingness.xml")
	if err != nil {
		t.Fatal(err)
	}
	run, err := gonmap.Parse(report)
	if err != nil {
		t.Fatal(err)
	}
	wantByHost := map[string]map[string]any{
		"192.0.2.42": {"willing": true},
		"192.0.2.43": {"willing": false},
		"192.0.2.44": nil,
	}
	if len(run.Hosts) != len(wantByHost) {
		t.Fatalf("parsed %d hosts, want %d", len(run.Hosts), len(wantByHost))
	}
	for _, host := range run.Hosts {
		ip := host.Addresses[0].Addr
		want, present := wantByHost[ip]
		if !present {
			t.Fatalf("unexpected host %s", ip)
		}
		delete(wantByHost, ip)
		if got := measuredXDMCPWillingness(host); !reflect.DeepEqual(got, want) {
			t.Errorf("host %s: willingness = %v, want %v", ip, got, want)
		}
	}
}

func TestMeasuredXDMCPWillingnessRejectsInsufficientEvidence(t *testing.T) {
	const service = `<service name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="willing; status: Ready"/>`
	const script = `<script id="broadcast-xdmcp-discover" output="192.0.2.42 - Willing"><elem key="willing">true</elem></script>`
	port := func(protocol string, number int, state, body string) string {
		return fmt.Sprintf(`<port protocol=%q portid="%d"><state state=%q reason="udp-response" reason_ttl="64"/>%s</port>`, protocol, number, state, body)
	}
	udp := func(body string) string { return port("udp", 177, "open", body) }
	valid := udp(service)
	for _, tc := range []struct {
		name, ports, hostScripts string
	}{
		{name: "no endpoint"},
		{name: "missing service", ports: udp("")},
		{name: "table service with copied marker", ports: udp(strings.Replace(service, `method="probed"`, `method="table"`, 1))},
		{name: "missing method", ports: udp(strings.Replace(service, ` method="probed"`, "", 1))},
		{name: "missing confidence", ports: udp(strings.Replace(service, ` conf="10"`, "", 1))},
		{name: "lower confidence", ports: udp(strings.Replace(service, `conf="10"`, `conf="8"`, 1))},
		{name: "different product", ports: udp(strings.Replace(service, `product="XDMCP"`, `product="other"`, 1))},
		{name: "different service", ports: udp(strings.Replace(service, `name="xdmcp"`, `name="other"`, 1))},
		{name: "tunneled service", ports: udp(strings.Replace(service, `method="probed"`, `method="probed" tunnel="ssl"`, 1))},
		{name: "open filtered", ports: port("udp", 177, "open|filtered", service)},
		{name: "filtered", ports: port("udp", 177, "filtered", service)},
		{name: "closed", ports: port("udp", 177, "closed", service)},
		{name: "malformed state", ports: port("udp", 177, "open ", service)},
		{name: "missing state", ports: `<port protocol="udp" portid="177">` + service + `</port>`},
		{name: "TCP 177", ports: port("tcp", 177, "open", service)},
		{name: "missing protocol", ports: port("", 177, "open", service)},
		{name: "other UDP port", ports: port("udp", 1177, "open", service)},
		{name: "raw NSE endpoint result", ports: udp(script)},
		{name: "raw NSE host result", ports: udp(""), hostScripts: script},
		{name: "hostname and fingerprint only", ports: udp(strings.Replace(service, `extrainfo="willing; status: Ready"`, `hostname="willing; status: Ready" servicefp="unwilling; status: Denied"`, 1))},
		{name: "duplicate endpoint rows", ports: valid + valid},
		{name: "duplicate with conflicting state", ports: valid + port("udp", 177, "closed", "")},
		{name: "duplicate with conflicting marker", ports: udp(strings.Replace(service, `willing;`, `unwilling;`, 1)) + valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertXDMCPWillingnessXML(t, tc.ports, tc.hostScripts, nil)
		})
	}

	for _, marker := range []string{
		"", "willing", "unwilling", "Willing; status: Ready", " willing; status: Ready",
		"willing; status: ", "unwilling; status: ", "willing; status:Ready",
		"status: willing; status: Ready", "unknown; status: unwilling; status: Denied",
	} {
		t.Run("malformed extra info "+marker, func(t *testing.T) {
			assertXDMCPWillingnessXML(t, udp(strings.Replace(service, "willing; status: Ready", marker, 1)), "", nil)
		})
	}

	t.Run("trimmed empty status preserves willing", func(t *testing.T) {
		assertXDMCPWillingnessXML(t, udp(strings.Replace(service, "willing; status: Ready", "willing; status:", 1)), "", map[string]any{"willing": true})
	})
	t.Run("trimmed empty status preserves unwilling", func(t *testing.T) {
		assertXDMCPWillingnessXML(t, udp(strings.Replace(service, "willing; status: Ready", "unwilling; status:", 1)), "", map[string]any{"willing": false})
	})

	t.Run("unrelated ports and NSE text do not affect evidence", func(t *testing.T) {
		assertXDMCPWillingnessXML(t, valid+port("tcp", 177, "open", script)+port("udp", 1177, "open", service), script, map[string]any{"willing": true})
	})
}

func assertXDMCPWillingnessXML(t *testing.T, ports, hostScripts string, want map[string]any) {
	t.Helper()
	run, err := gonmap.Parse([]byte(`<nmaprun><host><ports>` + ports + `</ports><hostscript>` + hostScripts + `</hostscript></host></nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	if got := measuredXDMCPWillingness(run.Hosts[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("willingness = %v, want %v", got, want)
	}
}
