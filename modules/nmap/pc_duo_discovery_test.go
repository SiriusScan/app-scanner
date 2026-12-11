package nmap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestExtractPcDuoDiscoverySavedXML(t *testing.T) {
	const serverCanary = "PCDUO-FIXTURE-SERVER"
	const hostCanary = "pc-duo-fixture-host"
	const state = `<state state="open" reason="udp-response" reason_ttl="64"/>`
	service := func(name, product string) string {
		return `<service name="` + name + `" product="` + product +
			`" method="probed" conf="10" extrainfo="Servername: ` + serverCanary +
			`" hostname="` + hostCanary + `"/>`
	}
	port := func(id, body string) string {
		return `<port protocol="udp" portid="` + id + `">` + body + `</port>`
	}
	hostService := service("pc-duo", "Vector PC-Duo")
	gatewayService := service("pc-duo-gw", "Vector PC-Duo Gateway Server")
	host := port("1505", state+hostService)
	gateway := port("2303", state+gatewayService)
	hostOnly := map[string]any{"pc_duo_host_responder": true}
	gatewayOnly := map[string]any{"pc_duo_gateway_responder": true}
	both := map[string]any{"pc_duo_host_responder": true, "pc_duo_gateway_responder": true}

	replaceHost := func(old, new string) string { return strings.Replace(host, old, new, 1) }
	replaceGateway := func(old, new string) string { return strings.Replace(gateway, old, new, 1) }
	for _, tc := range []struct {
		name, ports string
		want        map[string]any
	}{
		{name: "host only", ports: host, want: hostOnly},
		{name: "gateway only", ports: gateway, want: gatewayOnly},
		{name: "both roles", ports: host + gateway, want: both},
		{name: "neither role"},
		{name: "trimmed empty capture", ports: strings.ReplaceAll(host+gateway, "Servername: "+serverCanary, "Servername:"), want: both},
		{name: "whitespace-only capture", ports: replaceHost("Servername: "+serverCanary, "Servername:   ") + gateway, want: gatewayOnly},
		{name: "missing separator space", ports: replaceHost("Servername: ", "Servername:")},
		{name: "wrong marker", ports: replaceHost("Servername:", "Hostname:")},
		{name: "wrong port", ports: replaceHost(`portid="1505"`, `portid="1506"`)},
		{name: "wrong protocol", ports: replaceHost(`protocol="udp"`, `protocol="tcp"`)},
		{name: "wrong method", ports: replaceHost(`method="probed"`, `method="table"`) + gateway, want: gatewayOnly},
		{name: "wrong confidence", ports: host + replaceGateway(`conf="10"`, `conf="9"`), want: hostOnly},
		{name: "tunneled service", ports: replaceHost(`conf="10"`, `conf="10" tunnel="ssl"`)},
		{name: "wrong service", ports: replaceHost(`name="pc-duo"`, `name="pc-duo-gw"`)},
		{name: "wrong product", ports: host + replaceGateway(`product="Vector PC-Duo Gateway Server"`, `product="Vector PC-Duo"`), want: hostOnly},
		{name: "closed", ports: replaceHost(`state="open"`, `state="closed"`) + gateway, want: gatewayOnly},
		{name: "open filtered", ports: replaceHost(`state="open"`, `state="open|filtered"`)},
		{name: "missing service", ports: port("1505", state) + gateway, want: gatewayOnly},
		{name: "missing state", ports: host + port("2303", gatewayService), want: hostOnly},
		{name: "duplicate host port", ports: host + gateway + host, want: gatewayOnly},
		{name: "duplicate gateway port", ports: gateway + host + gateway, want: hostOnly},
		{name: "duplicate host service", ports: port("1505", state+hostService+hostService) + gateway, want: gatewayOnly},
		{name: "duplicate gateway state", ports: host + port("2303", state+state+gatewayService), want: hostOnly},
		{name: "unrelated TCP row", ports: host + gateway + replaceHost(`protocol="udp"`, `protocol="tcp"`), want: both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `<nmaprun><host><address addr="192.0.2.42" addrtype="ipv4"/><ports>` +
				tc.ports + `</ports></host></nmaprun>`
			if _, err := ParseScanOutput(context.Background(), doc); err != nil {
				t.Fatal(err)
			}
			raw := []byte(doc)
			run, err := gonmap.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			got := extractPcDuoDiscovery(run.Hosts[0].Ports, raw)
			if transcript := fmt.Sprint(got); strings.Contains(transcript, serverCanary) || strings.Contains(transcript, hostCanary) {
				t.Fatal("private fixture data escaped into the observation")
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PC-Duo discovery = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("duplicate parsed port with unique XML", func(t *testing.T) {
		raw := []byte(`<nmaprun><host><ports>` + host + gateway + `</ports></host></nmaprun>`)
		run, err := gonmap.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		ports := run.Hosts[0].Ports
		got := extractPcDuoDiscovery(append(ports, ports[0]), raw)
		if !reflect.DeepEqual(got, gatewayOnly) {
			t.Fatalf("PC-Duo discovery = %v, want %v", got, gatewayOnly)
		}
	})
}
