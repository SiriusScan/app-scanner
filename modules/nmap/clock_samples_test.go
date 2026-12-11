package nmap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestClockSamplesFromNmapXML(t *testing.T) {
	const date = "<elem key=\"date\">2026-12-11T15:41:45+00:00</elem>"
	const delta = "<elem key=\"delta\">120.0</elem>"
	script := func(id, body string) string { return "<script id=\"" + id + "\">" + body + "</script>" }
	port := func(n int, proto, body string) string {
		return fmt.Sprintf("<port protocol=%q portid=\"%d\"><state state=\"open\"/>%s</port>", proto, n, body)
	}
	sample := script("http-date", date+delta)
	const srtt = "<times srtt=\"215\"/>"
	host := func(ports, timing string) string {
		return "<host><ports>" + ports + "</ports>" + timing + "</host>"
	}
	capture := func(hosts string, inputs []string) map[string]any {
		t.Helper()
		ctx := WithHostInputCapture(context.Background(), inputs)
		if _, err := ParseScanOutput(ctx, "<nmaprun>"+hosts+"</nmaprun>"); err != nil {
			t.Fatal(err)
		}
		return MeasuredHostInputs(ctx)
	}
	report := host(port(443, "tcp", sample+script("ssl-date", date+"<elem key=\"delta\">-3</elem>"))+
		port(80, "tcp", script("http-date", ""))+port(123, "udp", sample), srtt)
	got := capture(report+host(port(9999, "tcp", sample), srtt), []string{"clock_samples"})
	want := map[string]any{"clock_samples": map[string]any{"srtt_us": int64(215), "samples": []any{
		map[string]any{"port": 443, "source": "http-date", "delta_seconds": int64(120)},
		map[string]any{"port": 443, "source": "ssl-date", "delta_seconds": int64(-3)},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, present := capture(report, []string{"port_states"})["clock_samples"]; present {
		t.Fatal("port membership selection received clock samples")
	}
	for _, timing := range []string{"", "<times srtt=\"-1\"/>", "<times srtt=\"0\"/>"} {
		result := capture(host(port(80, "tcp", sample), timing), []string{"clock_samples"})
		measurement, ok := result["clock_samples"].(map[string]any)
		value, timed := measurement["srtt_us"]
		if !ok || timed != (timing == "<times srtt=\"0\"/>") || (timed && value != int64(0)) {
			t.Fatalf("incorrect timing for %q: %v", timing, result)
		}
	}
	for name, body := range map[string]string{
		"missing date": delta, "missing delta": date, "duplicate date": date + date, "duplicate delta": date + delta + delta,
		"nonexistent date":                  strings.Replace(date, "12-11", "02-30", 1) + delta,
		"fractional date":                   strings.Replace(date, "45+", "45.9+", 1) + delta,
		"fractional delta":                  date + strings.Replace(delta, "120.0", "120.5", 1),
		"overflow":                          date + strings.Replace(delta, "120.0", "9223372036854775808", 1),
		"reference outside supported years": date + strings.Replace(delta, "120.0", "315537897599", 1),
		"nested pair":                       "<table>" + date + delta + "</table>",
	} {
		t.Run(name, func(t *testing.T) {
			got := capture(host(port(80, "tcp", sample)+port(443, "tcp", script("ssl-date", body)), srtt), []string{"clock_samples"})
			if len(got) != 0 {
				t.Fatalf("malformed measurement accepted: %v", got)
			}
		})
	}
	for _, xml := range []string{
		host(port(80, "tcp", sample+sample), srtt), host(port(80, "tcp", sample), "<times srtt=\"-2\"/>"),
		host(port(80, "tcp", script("ntp-info", date+delta)), srtt),
		"<host starttime=\"1704067190\" endtime=\"1704067220\"><hostscript>" + script("clock-skew", date+delta) + "</hostscript></host>",
	} {
		if got := capture(xml, []string{"clock_samples"}); len(got) != 0 {
			t.Fatalf("unexpected measurement: %v", got)
		}
	}
	var ports strings.Builder
	for i := 1; i <= 256; i++ {
		ports.WriteString(port(i, "tcp", sample))
	}
	if got := capture(host(ports.String(), srtt), []string{"clock_samples"}); len(got) != 1 {
		t.Fatal("maximum valid set rejected")
	}
	ports.WriteString(port(257, "tcp", sample))
	if got := capture(host(ports.String(), srtt), []string{"clock_samples"}); len(got) != 0 {
		t.Fatal("partial oversized data reached Lua")
	}
}
