package nmap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestExtractPcAnywhereDiscoverySavedXML(t *testing.T) {
	const canary = "FIXTURESRV"
	const state = `<state state="open" reason="udp-response" reason_ttl="64"/>`
	const service = `<service name="pc-anywhere" product="Symantec pcAnywhere" method="probed" conf="10" extrainfo="Servername: ` + canary + `" hostname="fixture-private-host"/>`
	port := func(body string) string {
		return `<port protocol="udp" portid="5632">` + body + `</port>`
	}
	valid := port(state + service)
	replace := func(old, new string) string { return strings.Replace(valid, old, new, 1) }
	for _, tc := range []struct {
		name, ports string
		observed    bool
	}{
		{name: "populated server name", ports: valid, observed: true},
		{name: "trimmed empty capture", ports: replace("Servername: "+canary, "Servername:"), observed: true},
		{name: "whitespace-only capture", ports: replace("Servername: "+canary, "Servername:   ")},
		{name: "missing separator space", ports: replace("Servername: "+canary, "Servername:"+canary)},
		{name: "wrong prefix", ports: replace("Servername:", "Hostname:")},
		{name: "empty extra info", ports: replace("Servername: "+canary, "")},
		{name: "ST status without a server name match", ports: replace("Servername: "+canary, "ST")},
		{name: "wrong port", ports: replace(`portid="5632"`, `portid="5633"`)},
		{name: "wrong protocol", ports: replace(`protocol="udp"`, `protocol="tcp"`)},
		{name: "wrong method", ports: replace(`method="probed"`, `method="table"`)},
		{name: "wrong confidence", ports: replace(`conf="10"`, `conf="9"`)},
		{name: "tunneled service", ports: replace(`conf="10"`, `conf="10" tunnel="ssl"`)},
		{name: "wrong service", ports: replace(`name="pc-anywhere"`, `name="other"`)},
		{name: "wrong product", ports: replace(`product="Symantec pcAnywhere"`, `product="other"`)},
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
			doc := `<nmaprun><host><address addr="192.0.2.42" addrtype="ipv4"/><ports>` +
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
			got := extractPcAnywhereDiscovery(run.Hosts[0].Ports, raw)
			var want map[string]any
			if tc.observed {
				want = map[string]any{"pcanywhere_responder": true}
			}
			if strings.Contains(fmt.Sprint(got), canary) {
				t.Fatal("server name escaped into the observation")
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("pcAnywhere discovery = %v, want %v", got, want)
			}
		})
	}
}
