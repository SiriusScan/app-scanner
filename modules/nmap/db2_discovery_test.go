package nmap

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestMeasuredDB2DiscoverySavedXML(t *testing.T) {
	xml, err := os.ReadFile("testdata/broadcast-db2-discover-service.xml")
	if err != nil {
		t.Fatal(err)
	}
	run, err := gonmap.Parse(xml)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"release": "9.07.0"}
	if got := measuredDB2Discovery(run.Hosts[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("DB2 discovery = %v, want %v", got, want)
	}
}

func TestMeasuredDB2DiscoveryEvidence(t *testing.T) {
	const service = `<service name="ibm-db2" product="IBM DB2 Database Server" version="9.07.0" extrainfo="Hostname: DISCOVERY-EXAMPLE" method="probed" conf="10"><cpe>cpe:/a:ibm:db2:9.07.0</cpe></service>`
	const openUDP = `<port protocol="udp" portid="523"><state state="open" reason="udp-response" reason_ttl="64"/>`
	const port = openUDP + service + `</port>`
	const script = `<script id="broadcast-db2-discover" output="192.0.2.42 - Host: DISCOVERY-EXAMPLE; Version: IBM DB2 v9.07.0"/>`
	const label = `<service name="ibm-db2" method="table" conf="3"/>`
	for _, tt := range []struct {
		name       string
		ports      string
		hostScript string
		release    string
	}{
		{name: "measured service", ports: port, release: "9.07.0"},
		{name: "verbatim multi-digit hotfix", ports: strings.ReplaceAll(port, "9.07.0", "8.01.002"), release: "8.01.002"},
		{name: "missing UDP endpoint"},
		{name: "TCP port", ports: strings.Replace(port, `protocol="udp"`, `protocol="tcp"`, 1)},
		{name: "other UDP port", ports: strings.Replace(port, `portid="523"`, `portid="1523"`, 1)},
		{name: "TCP service and UDP label", ports: strings.Replace(port, `protocol="udp"`, `protocol="tcp"`, 1) + openUDP + label + `</port>`},
		{name: "table label only", ports: openUDP + label + `</port>`},
		{name: "table provenance", ports: strings.Replace(port, `method="probed"`, `method="table"`, 1)},
		{name: "missing provenance", ports: strings.Replace(port, ` method="probed"`, "", 1)},
		{name: "missing confidence", ports: strings.Replace(port, ` conf="10"`, "", 1)},
		{name: "low confidence", ports: strings.Replace(port, `conf="10"`, `conf="8"`, 1)},
		{name: "tunneling", ports: strings.Replace(port, `method="probed"`, `tunnel="ssl" method="probed"`, 1)},
		{name: "wrong service", ports: strings.Replace(port, `name="ibm-db2"`, `name="ibm-db2-admin"`, 1)},
		{name: "wrong product", ports: strings.Replace(port, "IBM DB2 Database Server", "UDB", 1)},
		{name: "ordinary DB2 identity", ports: strings.Replace(port, ` extrainfo="Hostname: DISCOVERY-EXAMPLE"`, ` ostype="Linux"`, 1)},
		{name: "missing discovery identity", ports: strings.Replace(port, ` extrainfo="Hostname: DISCOVERY-EXAMPLE"`, "", 1)},
		{name: "arbitrary banner", ports: strings.Replace(port, "Hostname: DISCOVERY-EXAMPLE", "IBM DB2 v9.07.0", 1)},
		{name: "trimmed empty hostname extra info", ports: strings.Replace(port, "Hostname: DISCOVERY-EXAMPLE", "Hostname:", 1), release: "9.07.0"},
		{name: "empty hostname extra info", ports: strings.Replace(port, "Hostname: DISCOVERY-EXAMPLE", "Hostname: ", 1)},
		{name: "closed UDP", ports: strings.Replace(port, `state="open"`, `state="closed"`, 1)},
		{name: "open or filtered UDP", ports: strings.Replace(port, `state="open"`, `state="open|filtered"`, 1)},
		{name: "host script only", hostScript: script},
		{name: "port script only", ports: openUDP + script + `</port>`},
		{name: "missing version", ports: strings.Replace(port, ` version="9.07.0"`, "", 1)},
		{name: "missing CPE", release: "9.07.0", ports: strings.Replace(port, `<cpe>cpe:/a:ibm:db2:9.07.0</cpe>`, "", 1)},
		{name: "unversioned CPE", release: "9.07.0", ports: strings.Replace(port, `db2:9.07.0</cpe>`, `db2</cpe>`, 1)},
		{name: "different CPE version", ports: strings.Replace(port, `db2:9.07.0</cpe>`, `db2:9.07.1</cpe>`, 1)},
		{name: "different CPE product", ports: strings.Replace(port, `cpe:/a:ibm:db2:`, `cpe:/a:ibm:other:`, 1)},
		{name: "duplicate CPE", release: "9.07.0", ports: strings.Replace(port, `</cpe>`, `</cpe><cpe>cpe:/a:ibm:db2:9.07.0</cpe>`, 1)},
		{name: "additional OS CPE", ports: strings.Replace(port, "</service>", "<cpe>cpe:/o:ibm:aix</cpe></service>", 1), release: "9.07.0"},
		{name: "max Nmap version field without CPE", release: "9.07." + strings.Repeat("1", 73), ports: strings.ReplaceAll(strings.Replace(port, `<cpe>cpe:/a:ibm:db2:9.07.0</cpe>`, "", 1), "9.07.0", "9.07."+strings.Repeat("1", 73))},
		{name: "release exceeds Nmap version field without CPE", ports: strings.ReplaceAll(strings.Replace(port, `<cpe>cpe:/a:ibm:db2:9.07.0</cpe>`, "", 1), "9.07.0", "9.07."+strings.Repeat("1", 74))},
		{name: "additional conflicting CPE", ports: strings.Replace(port, `</cpe>`, `</cpe><cpe>cpe:/a:ibm:db2:9.07.1</cpe>`, 1)},
		{name: "duplicate endpoint", ports: port + port},
		{name: "conflicting endpoint", ports: port + strings.ReplaceAll(port, "9.07.0", "9.07.1")},
		{name: "incomplete duplicate endpoint", ports: port + openUDP + label + `</port>`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var want map[string]any
			if tt.release != "" {
				want = map[string]any{"release": tt.release}
			}
			assertDB2DiscoveryXML(t, "<host><ports>"+tt.ports+"</ports><hostscript>"+tt.hostScript+"</hostscript></host>", want)
		})
	}

	for _, version := range []string{"", "10.05.0", "09.07.0", "9.7.0", "9.007.0", "9.07.", "9.07.-1", "9.07.0.1", "9.07.０", "9.07.0&#xa;", " 9.07.0", "IBM DB2 v9.07.0", "SQL09070"} {
		t.Run("invalid version "+version, func(t *testing.T) {
			assertDB2DiscoveryXML(t, "<host><ports>"+strings.ReplaceAll(port, "9.07.0", version)+"</ports></host>", nil)
		})
	}
	t.Run("other host supplies no evidence", func(t *testing.T) {
		assertDB2DiscoveryXML(t, `<host><address addr="192.0.2.1" addrtype="ipv4"/></host><host><ports>`+port+`</ports></host>`, nil)
	})
}

func assertDB2DiscoveryXML(t *testing.T, hosts string, want map[string]any) {
	t.Helper()
	run, err := gonmap.Parse([]byte("<nmaprun>" + hosts + "</nmaprun>"))
	if err != nil {
		t.Fatal(err)
	}
	if got := measuredDB2Discovery(run.Hosts[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("DB2 discovery = %v, want %v", got, want)
	}
}

func TestMeasuredDB2DiscoveryRejectsDuplicateElements(t *testing.T) {
	const first = `<service name="ibm-db2" product="IBM DB2 Database Server" version="9.07.0" extrainfo="Hostname: DISCOVERY-EXAMPLE" method="probed" conf="10"><cpe>cpe:/a:ibm:db2:9.07.0</cpe></service>`
	const second = `<service name="ibm-db2" product="IBM DB2 Database Server" version="9.08.0" extrainfo="Hostname: DISCOVERY-EXAMPLE" method="probed" conf="10"><cpe>cpe:/a:ibm:db2:9.08.0</cpe></service>`
	doc := `<nmaprun><host><address addr="192.0.2.42" addrtype="ipv4"/><ports><port protocol="udp" portid="523">` +
		`<state state="open" reason="udp-response" reason_ttl="64"/>` + first + second + `</port></ports></host></nmaprun>`
	ctx := WithHostInputCapture(context.Background(), []string{"db2_discovery"})
	if _, err := ParseScanOutput(ctx, doc); err != nil {
		t.Fatal(err)
	}
	if got, ok := MeasuredHostInputs(ctx)["db2_discovery"]; ok {
		t.Fatalf("duplicate service elements unexpectedly yielded %v", got)
	}
}
