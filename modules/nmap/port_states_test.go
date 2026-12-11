package nmap

import (
	"context"
	"reflect"
	"testing"
)

func TestMeasuredPortMembership(t *testing.T) {
	port := `<port protocol="tcp" portid="0"><state state="closed"/></port>`
	group := `<extraports state="filtered" count="3"><extrareasons proto="sctp" count="3" ports="9,11-12"/></extraports>`
	row := func(proto, state, ports string) any {
		return map[string]any{"protocol": proto, "state": state, "ports": ports}
	}
	for _, tc := range []struct {
		name, xml string
		want      any
	}{
		{"named", port + group, map[string]any{"complete": true, "rows": []any{row("tcp", "closed", "0"), row("sctp", "filtered", "9,11-12")}}},
		{"bounds", `<extraports state="unfiltered" count="65536"><extrareasons count="65536" proto="udp" ports="0-65535"/></extraports>`, map[string]any{"complete": true, "rows": []any{row("udp", "unfiltered", "0-65535")}}},
		{"partially named", port + `<extraports state="closed" count="3"><extrareasons count="1" proto="udp" ports="19"/><extrareasons count="2" reason="reset"/></extraports>`, map[string]any{"complete": false, "rows": []any{row("tcp", "closed", "0"), row("udp", "closed", "19")}}},
		{"count only", `<extraports count="23" state="filtered"/>`, map[string]any{"complete": false, "rows": []any{}}},
		{"no measurements", "", nil},
		{"missing port number", `<port protocol="tcp"><state state="closed"/></port>`, nil},
		{"conflicting state", port + `<port protocol="tcp" portid="0"><state state="open"/></port>`, nil},
		{"range exceeds count", `<extraports count="1" state="filtered"><extrareasons count="1" proto="tcp" ports="22-23"/></extraports>`, nil},
		{"range out of bounds", `<extraports count="1" state="closed"><extrareasons count="1" proto="tcp" ports="65536"/></extraports>`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithHostInputCapture(context.Background(), []string{"port_states"})
			if _, err := ParseScanOutput(ctx, `<nmaprun><host><ports>`+tc.xml+`</ports></host></nmaprun>`); err != nil {
				t.Fatal(err)
			}
			got := MeasuredHostInputs(ctx)["port_states"]
			if tc.want == nil {
				if got != nil {
					t.Fatalf("unexpected membership: %v", got)
				}
			} else if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v; want %v", got, tc.want)
			}
		})
	}
}

func TestPortMembershipWithholdsOversizedArgument(t *testing.T) {
	values := new([65536]byte)
	for n := range values {
		values[n] = byte(1 + n%2)
	}
	if rows := (portMembership{"tcp": values}).rows(false); rows != nil {
		t.Fatal("oversized membership reached the argument table")
	}
}
