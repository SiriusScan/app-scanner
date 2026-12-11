package nmap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestExtractSybaseDiscoverySavedXML(t *testing.T) {
	const canary = "demo"
	const state = `<state state="open" reason="udp-response" reason_ttl="64"/>`
	const service = `<service name="sybaseanywhere" product="Sybase SQL Anywhere" method="probed" conf="10" extrainfo="Instance name: ` + canary + `" version="fixture-version"><cpe>cpe:/a:fixture:private</cpe></service>`
	port := func(body string) string {
		return `<port protocol="udp" portid="2638">` + body + `<script id="broadcast-sybase-asa-discover"><elem key="port">41321</elem></script></port>`
	}
	valid := port(state + service)
	replace := func(old, new string) string { return strings.Replace(valid, old, new, 1) }
	for _, tc := range []struct {
		name, ports string
		observed    bool
	}{
		{name: "populated instance name", ports: valid, observed: true},
		{name: "trimmed empty capture", ports: replace("Instance name: "+canary, "Instance name:"), observed: true},
		{name: "whitespace-only capture", ports: replace("Instance name: "+canary, "Instance name:   ")},
		{name: "missing separator space", ports: replace("Instance name: "+canary, "Instance name:"+canary)},
		{name: "wrong prefix", ports: replace("Instance name:", "Hostname:")},
		{name: "empty extra info", ports: replace("Instance name: "+canary, "")},
		{name: "wrong port", ports: replace(`portid="2638"`, `portid="2639"`)},
		{name: "wrong protocol", ports: replace(`protocol="udp"`, `protocol="tcp"`)},
		{name: "wrong method", ports: replace(`method="probed"`, `method="table"`)},
		{name: "wrong confidence", ports: replace(`conf="10"`, `conf="9"`)},
		{name: "tunneled service", ports: replace(`conf="10"`, `conf="10" tunnel="ssl"`)},
		{name: "wrong service", ports: replace(`name="sybaseanywhere"`, `name="other"`)},
		{name: "wrong product", ports: replace(`product="Sybase SQL Anywhere"`, `product="other"`)},
		{name: "closed", ports: replace(`state="open"`, `state="closed"`)},
		{name: "open filtered", ports: replace(`state="open"`, `state="open|filtered"`)},
		{name: "missing service", ports: port(state)},
		{name: "missing state", ports: port(service)},
		{name: "duplicate port", ports: valid + valid},
		{name: "duplicate service", ports: port(state + service + service)},
		{name: "duplicate state", ports: port(state + state + service)},
		{name: "unrelated TCP row", ports: valid + replace(`protocol="udp"`, `protocol="tcp"`), observed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>` +
				tc.ports + `</ports></host></nmaprun>`
			// Exercise scanner XML parsing, then pass the parsed port type
			// and original XML to the extractor independently of dispatch.
			if _, err := ParseScanOutput(context.Background(), doc); err != nil {
				t.Fatal(err)
			}
			raw := []byte(doc)
			run, err := gonmap.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			got := extractSybaseDiscovery(run.Hosts[0].Ports, raw)
			var want map[string]any
			if tc.observed {
				want = map[string]any{"sql_anywhere_responder": true}
			}
			for _, value := range []string{canary, "41321", "fixture-version", "cpe:/a:fixture:private"} {
				if strings.Contains(fmt.Sprint(got), value) {
					t.Fatalf("fixture value %q escaped into the observation", value)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Sybase discovery = %v, want %v", got, want)
			}
		})
	}
}

func TestParseScanOutputUDPDiscoveryHostInputs(t *testing.T) {
	const pcAnywhere = `<port protocol="udp" portid="5632"><state state="open"/><service name="pc-anywhere" product="Symantec pcAnywhere" extrainfo="Servername: PRIVATE-PC" method="probed" conf="10"/></port>`
	const pcDuoHost = `<port protocol="udp" portid="1505"><state state="open"/><service name="pc-duo" product="Vector PC-Duo" extrainfo="Servername: PRIVATE-HOST" method="probed" conf="10"/></port>`
	const pcDuoGW = `<port protocol="udp" portid="2303"><state state="open"/><service name="pc-duo-gw" product="Vector PC-Duo Gateway Server" extrainfo="Servername: PRIVATE-GW" method="probed" conf="10"/></port>`
	const sybase = `<port protocol="udp" portid="2638"><state state="open"/><service name="sybaseanywhere" product="Sybase SQL Anywhere" extrainfo="Instance name: PRIVATE-ASA" method="probed" conf="10"/></port>`

	doc := `<nmaprun><host><address addr="192.0.2.42" addrtype="ipv4"/><ports>` +
		pcAnywhere + pcDuoHost + pcDuoGW + sybase + `</ports></host></nmaprun>`

	t.Run("captured when requested", func(t *testing.T) {
		ctx := WithHostInputCapture(context.Background(), []string{
			"pcanywhere_discovery", "pc_duo_discovery", "sybase_discovery",
		})
		if _, err := ParseScanOutput(ctx, doc); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"pcanywhere_discovery": map[string]any{"pcanywhere_responder": true},
			"pc_duo_discovery":     map[string]any{"pc_duo_host_responder": true, "pc_duo_gateway_responder": true},
			"sybase_discovery":     map[string]any{"sql_anywhere_responder": true},
		}
		if got := MeasuredHostInputs(ctx); !reflect.DeepEqual(got, want) {
			t.Fatalf("MeasuredHostInputs = %#v, want %#v", got, want)
		}
	})

	t.Run("omitted when unrequested", func(t *testing.T) {
		ctx := WithHostInputCapture(context.Background(), []string{"port_states"})
		if _, err := ParseScanOutput(ctx, doc); err != nil {
			t.Fatal(err)
		}
		got := MeasuredHostInputs(ctx)
		for _, key := range []string{"pcanywhere_discovery", "pc_duo_discovery", "sybase_discovery"} {
			if _, ok := got[key]; ok {
				t.Fatalf("unrequested key %q populated: %#v", key, got[key])
			}
		}
	})

	t.Run("omitted on duplicate service element", func(t *testing.T) {
		dupDoc := `<nmaprun><host><address addr="192.0.2.42" addrtype="ipv4"/><ports>` +
			`<port protocol="udp" portid="5632"><state state="open"/><service name="pc-anywhere" product="Symantec pcAnywhere" extrainfo="Servername: A" method="probed" conf="10"/><service name="pc-anywhere" product="Symantec pcAnywhere" extrainfo="Servername: B" method="probed" conf="10"/></port>` +
			`<port protocol="udp" portid="1505"><state state="open"/><service name="pc-duo" product="Vector PC-Duo" extrainfo="Servername: A" method="probed" conf="10"/><service name="pc-duo" product="Vector PC-Duo" extrainfo="Servername: B" method="probed" conf="10"/></port>` +
			`<port protocol="udp" portid="2303"><state state="open"/><service name="pc-duo-gw" product="Vector PC-Duo Gateway Server" extrainfo="Servername: A" method="probed" conf="10"/><service name="pc-duo-gw" product="Vector PC-Duo Gateway Server" extrainfo="Servername: B" method="probed" conf="10"/></port>` +
			`<port protocol="udp" portid="2638"><state state="open"/><service name="sybaseanywhere" product="Sybase SQL Anywhere" extrainfo="Instance name: A" method="probed" conf="10"/><service name="sybaseanywhere" product="Sybase SQL Anywhere" extrainfo="Instance name: B" method="probed" conf="10"/></port>` +
			`</ports></host></nmaprun>`
		ctx := WithHostInputCapture(context.Background(), []string{
			"pcanywhere_discovery", "pc_duo_discovery", "sybase_discovery",
		})
		if _, err := ParseScanOutput(ctx, dupDoc); err != nil {
			t.Fatal(err)
		}
		got := MeasuredHostInputs(ctx)
		for _, key := range []string{"pcanywhere_discovery", "pc_duo_discovery", "sybase_discovery"} {
			if _, ok := got[key]; ok {
				t.Fatalf("duplicate service element yielded %q: %#v", key, got[key])
			}
		}
	})
}
