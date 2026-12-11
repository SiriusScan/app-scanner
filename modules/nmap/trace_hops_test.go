package nmap

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestMeasuredTraceHops(t *testing.T) {
	const address = `<address addrtype="ipv4" addr="192.0.2.77"/>`
	const target = `<hop ttl="1" ipaddr="192.0.2.77" rtt="--"/>`
	const router = `<hop ttl="1" ipaddr="198.51.100.10" rtt="0.30"/>`
	const targetTTL2 = `<hop ttl="2" ipaddr="192.0.2.77" rtt="0.42"/>`
	const traceStart = `<trace proto="icmp">`
	const traceEnd = `</trace>`
	measurement := func(count int, complete bool) map[string]any {
		return map[string]any{"trace_hops": map[string]any{"count": count, "complete": complete}}
	}
	var maxTrace strings.Builder
	for ttl := 1; ttl <= maxTraceTTL; ttl++ {
		fmt.Fprintf(&maxTrace, `<hop ttl="%d" ipaddr="198.51.100.%d"/>`, ttl, ttl)
	}

	for _, tc := range []struct {
		name, content string
		want          map[string]any
	}{
		{"absent", address, nil},
		{"empty", address + `<trace/>`, nil},
		{"missing target address", traceStart + router + traceEnd, nil},
		{"direct renderer layout", address + `<trace>` + target + traceEnd, measurement(0, true)},
		{"target only with a missing TTL", address + traceStart + targetTTL2 + traceEnd, measurement(0, false)},
		{"complete", address + traceStart + router + targetTTL2 + traceEnd, measurement(1, true)},
		{"responding hop without destination", address + traceStart + router + traceEnd, measurement(1, false)},
		{"maximum partial count", address + traceStart + maxTrace.String() + traceEnd, measurement(30, false)},
		{"explicit timeout row", address + traceStart + router + `<hop ttl="2" rtt="--"/><hop ttl="3" ipaddr="192.0.2.77"/>` + traceEnd, measurement(1, false)},
		{"no responding addresses", address + traceStart + `<hop ttl="1"/><hop ttl="2" host="unmeasured.example"/>` + traceEnd, nil},
		{"later host is ignored", address + `</host><host>` + address + traceStart + router + traceEnd, nil},
		{"invalid IP", address + traceStart + `<hop ttl="1" ipaddr="unmeasured.example"/>` + targetTTL2 + traceEnd, nil},
		{"invalid TTL", address + traceStart + `<hop ttl="31" ipaddr="198.51.100.25"/>` + traceEnd, nil},
		{"fractional TTL", address + traceStart + `<hop ttl="1.5" ipaddr="198.51.100.25"/>` + traceEnd, nil},
		{"duplicate TTL", address + traceStart + router + router + traceEnd, nil},
		{"multiple trace blocks", address + traceStart + router + traceEnd + traceStart + target + traceEnd, nil},
		{"hop after destination", address + traceStart + target + `<hop ttl="2" ipaddr="198.51.100.20"/>` + traceEnd, nil},
		{"excludes confirmed addresses and keeps distinct hops sharing a hostname", address + `<address addrtype="ipv6" addr="2001:db8::a"/>
		<hostnames><hostname name="destination.example." type="user"/><hostname name="192.0.2.78" type="user"/></hostnames>` +
			traceStart + `<hop ttl="1" ipaddr="2001:0db8:0:0::A"/>
			<hop ttl="2" ipaddr="192.0.2.79" host="DESTINATION.EXAMPLE"/>
			<hop ttl="3" ipaddr="::ffff:192.0.2.78"/>
			<hop ttl="4" ipaddr="::ffff:198.51.100.10"/>
			<hop ttl="5" ipaddr="198.51.100.10"/>
			<hop ttl="6" ipaddr="192.0.2.79"/>
			<hop ttl="7" ipaddr="::ffff:192.0.2.77"/>` + traceEnd, measurement(3, true)},
		{"IPv6 canonical duplicates", `<address addrtype="ipv6" addr="2001:db8::1"/>` + traceStart +
			`<hop ttl="1" ipaddr="2001:db8::2"/><hop ttl="2" ipaddr="2001:0DB8:0000::2"/>
			<hop ttl="3" ipaddr="2001:0db8:0::1"/>` + traceEnd, measurement(1, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithHostInputCapture(context.Background(), []string{"trace_hops"})
			_, err := ParseScanOutput(ctx, "<nmaprun><host>"+tc.content+"</host></nmaprun>")
			if err != nil {
				t.Fatal(err)
			}
			if got := MeasuredHostInputs(ctx); !(len(got) == 0 && tc.want == nil) && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("host inputs = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestMeasuredTraceHopsRendererXML(t *testing.T) {
	output, err := os.ReadFile("testdata/traceroute.xml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		requested []string
		want      map[string]any
	}{
		{[]string{"trace_hops"}, map[string]any{"trace_hops": map[string]any{"count": 2, "complete": false}}},
		{[]string{"clock_samples"}, map[string]any{}},
	} {
		ctx := WithHostInputCapture(context.Background(), tc.requested)
		host, err := ParseScanOutput(ctx, string(output))
		if err != nil {
			t.Fatal(err)
		}
		if host.IP != "192.0.2.77" || len(host.Ports) != 1 || host.Ports[0].Number != 443 {
			t.Fatalf("unexpected host: %+v", host)
		}
		if got := MeasuredHostInputs(ctx); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("host inputs = %#v, want %#v", got, tc.want)
		}
	}
}

func TestTraceProgressAndCaptureReuse(t *testing.T) {
	ctx := WithHostInputCapture(context.Background(), []string{"trace_hops"})
	const xml = `<nmaprun><taskprogress task="Traceroute" %s/>
		<host><address addr="192.0.2.77" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>
		<trace><hop ttl="1" ipaddr="192.0.2.77" rtt="--"/></trace></host></nmaprun>`
	for _, tc := range []struct{ progress, next string }{
		{`remaining="--"`, "<nmaprun/>"},
		{`etc="--"`, "<nmaprun>"},
	} {
		host, err := ParseScanOutput(ctx, fmt.Sprintf(xml, tc.progress))
		if err != nil || host.IP != "192.0.2.77" || len(host.Ports) != 1 || host.Ports[0].Number != 443 || MeasuredHostInputs(ctx)["trace_hops"] == nil {
			t.Fatalf("progress %s: host=%v input=%v error=%v", tc.progress, host, MeasuredHostInputs(ctx), err)
		}
		_, _ = ParseScanOutput(ctx, tc.next)
		if got := MeasuredHostInputs(ctx); len(got) != 0 {
			t.Fatalf("subsequent report %q retained measured inputs %v", tc.next, got)
		}
	}
}
