package nmap

import (
	"fmt"
	"reflect"
	"testing"

	gonmap "github.com/lair-framework/go-nmap"
)

func TestMeasuredSMBUptime(t *testing.T) {
	const current = `<elem key="date">2017-07-28T03:07:57</elem>`
	const boot = `<elem key="start_date">2017-07-20T09:29:49</elem>`
	const sameSecond = `<elem key="start_date">2017-07-28T03:07:57</elem>`
	const failure = `<script id="smb2-time" output="Protocol negotiation failed (SMB2)"/>`
	script := func(body string) string {
		return `<script id="smb2-time" output="&#xa;  date: 2017-07-28T03:07:57&#xa;  start_date: 2017-07-20T09:29:49">` + body + `</script>`
	}
	port := func(number int, protocol, state, body string) string {
		return fmt.Sprintf(`<port protocol=%q portid="%d"><state state=%q/>%s</port>`, protocol, number, state, body)
	}
	const wantCurrent = int64(1501211277)
	const wantBoot = int64(1500542989)
	const maxUnix = int64(253402300799)
	const minUnix = int64(-11644473599)
	open445 := port(445, "tcp", "open", "")
	pair := script(current + boot)
	for _, tc := range []struct {
		name, ports, hostScripts string
		wantCurrent, wantBoot    int64
	}{
		{name: "stock host rule", ports: open445, hostScripts: pair, wantCurrent: wantCurrent, wantBoot: wantBoot},
		{name: "host rule custom port and reverse element order", ports: port(1445, "tcp", "open", ""), hostScripts: script(boot + current), wantCurrent: wantCurrent, wantBoot: wantBoot},
		{name: "explicit TCP port and unrelated UDP", ports: port(139, "tcp", "open", pair) + port(445, "udp", "open", pair), wantCurrent: wantCurrent, wantBoot: wantBoot},
		{name: "zero elapsed", ports: open445, hostScripts: script(current + sameSecond), wantCurrent: wantCurrent, wantBoot: wantCurrent},
		{name: "calendar bounds", ports: open445, hostScripts: script(`<elem key="date">9999-12-31T23:59:59</elem><elem key="start_date">1601-01-01T00:00:01</elem>`), wantCurrent: maxUnix, wantBoot: minUnix},
		{name: "UDP only", ports: port(445, "udp", "open", pair)},
		{name: "host result requires open TCP", ports: port(445, "udp", "open", "") + port(445, "tcp", "closed", ""), hostScripts: pair},
		{name: "invalid TCP port", ports: port(65536, "tcp", "open", pair)},
		{name: "closed TCP port", ports: open445 + port(139, "tcp", "closed", pair)},
		{name: "unrelated script", ports: open445, hostScripts: `<script id="smb2-vuln-uptime">` + current + boot + `</script>`},
		{name: "failed negotiation", ports: open445, hostScripts: failure},
		{name: "text only", ports: open445, hostScripts: script("")},
		{name: "unavailable boot time", ports: open445, hostScripts: script(current + `<elem key="start_date">N/A</elem>`)},
		{name: "boot omitted", ports: open445, hostScripts: script(current)},
		{name: "current omitted", ports: open445, hostScripts: script(boot)},
		{name: "duplicate field", ports: open445, hostScripts: script(boot + boot)},
		{name: "extra field", ports: open445, hostScripts: script(current + boot + `<elem key="extra">1</elem>`)},
		{name: "nested table", ports: open445, hostScripts: script(`<table>` + current + boot + `</table>`)},
		{name: "nested extra table", ports: open445, hostScripts: script(current + boot + `<table/>`)},
		{name: "duplicate host response", ports: open445, hostScripts: pair + pair},
		{name: "failed and successful responses", ports: port(139, "tcp", "open", failure) + port(445, "tcp", "open", pair)},
		{name: "conflicting complete pairs", ports: port(139, "tcp", "open", pair) + port(445, "tcp", "open", script(current+sameSecond))},
		{name: "host response conflicts with TCP port response", ports: port(445, "tcp", "open", pair), hostScripts: script(current + sameSecond)},
		{name: "halves on different TCP ports", ports: port(139, "tcp", "open", script(current)) + port(445, "tcp", "open", script(boot))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want map[string]any
			if tc.wantBoot != 0 {
				want = map[string]any{"current_unix_s": tc.wantCurrent, "boot_unix_s": tc.wantBoot}
			}
			assertMeasuredSMBUptimeXML(t, tc.ports, tc.hostScripts, want)
		})
	}

	for _, bootDate := range []string{
		"", "0", "1601-01-01T00:00:00", "1600-12-31T23:59:59", "1970-01-01T00:00:00",
		"2017-07-28T03:07:58", "2017-02-29T03:07:57", "2017-07-20T24:00:00", "2017-07-20T03:07:60",
		"2017-07-20T3:07:57", "2017-07-20T03:07:57.0", "2017-07-20T03:07:57Z", "2017-07-20T03:07:57+00:00",
		"2017-07-20 03:07:57", "2017-07-20?", "10000-01-01T00:00:00", "Invalid timestamp: -1",
	} {
		t.Run("invalid boot "+bootDate, func(t *testing.T) {
			assertMeasuredSMBUptimeXML(t, open445, script(current+`<elem key="start_date">`+bootDate+`</elem>`), nil)
		})
	}
}

func assertMeasuredSMBUptimeXML(t *testing.T, ports, hostScripts string, want map[string]any) {
	t.Helper()
	run, err := gonmap.Parse([]byte(`<nmaprun><host><ports>` + ports + `</ports><hostscript>` + hostScripts + `</hostscript></host></nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	if got := measuredSMBUptime(run.Hosts[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("measuredSMBUptime = %v, want %v", got, want)
	}
}
