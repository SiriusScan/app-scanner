package nmap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestScanInputCapture(t *testing.T) {
	const xml = `<nmaprun><host><address addrtype="ipv4" addr="192.0.2.1"/>
	<address addrtype="mac" addr="02:AA:BB:CC:DD:EE"/><ports>
	<port protocol="tcp" portid="0"><state state="open"/></port>
	<port protocol="tcp" portid="81"><state state="open|filtered"/></port>
	<port protocol="udp" portid="53"><state state="open"/></port>
	<port protocol="tcp" portid="22"><state state="closed"/></port>
	<extraports state="open|filtered" count="3"><extrareasons proto="udp" ports="5300-5301" count="2"/></extraports>
	</ports></host></nmaprun>`
	ctx := WithHostInputCapture(context.Background(), []string{"port_index", "mac_groups"})
	if _, err := ParseScanOutput(ctx, xml); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"mac_groups": "02:aa:bb:cc:dd:ee", "port_index": map[string]any{
		"complete": false, "rows": []any{map[string]any{"protocol": "tcp", "ports": "0,81"}, map[string]any{"protocol": "udp", "ports": "53,5300-5301"}}}}
	if got := MeasuredHostInputs(ctx); !reflect.DeepEqual(got, want) {
		t.Fatalf("inputs=%v", got)
	}
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:ab:cd:ef:00:11", "invalid", "02:00:00:00:00:11:22:33", "02:aa:bb:cc:dd:ef"} {
		const first = `<address addrtype="mac" addr="02:aa:bb:cc:dd:ee"/>`
		host := `<nmaprun><host>` + first + `<address addrtype="mac" addr="` + mac + `"/></host></nmaprun>`
		if _, err := ParseScanOutput(ctx, host); err != nil {
			t.Fatal(err)
		}
		if got := MeasuredHostInputs(ctx); len(got) != 0 {
			t.Fatalf("unexpected inputs for %q: %v", mac, got)
		}
	}
}

func TestIndexHasIndependentPortBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/></port>`)
	for n := 10000; n < 22000; n++ {
		state := []string{"filtered", "closed"}[n%2]
		fmt.Fprintf(&b, `<port protocol="tcp" portid="%d"><state state="%s"/></port>`, n, state)
	}
	b.WriteString("</ports></host></nmaprun>")
	ctx := WithHostInputCapture(context.Background(), []string{"port_states", "port_index"})
	if _, err := ParseScanOutput(ctx, b.String()); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"port_index": map[string]any{"complete": true, "rows": []any{map[string]any{"protocol": "tcp", "ports": "443"}}}}
	if got := MeasuredHostInputs(ctx); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}
