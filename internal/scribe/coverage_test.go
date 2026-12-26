package scribe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// covModule returns a module without a rule that performs calls and then
// returns result, a Lua table.
func covModule(calls, result string) string {
	return `return { api_version = 1, action = function(target, args) ` + calls + ` return ` + result + ` end }`
}

const covGet = `pcall(sirius.call, "http.get", "/");`

func covServer(t *testing.T) (string, int) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/busy":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/denied":
			w.WriteHeader(http.StatusUnauthorized)
		case "/large":
			_, _ = w.Write(make([]byte, defaultMaxBodyBytes+1))
		}
	}))
	t.Cleanup(server.Close)
	ip, port := endpoint(t, server)
	return ip, int(port)
}

func TestCoverageClassifiesWhatModulesReport(t *testing.T) {
	ip, port := covServer(t)
	unreachable := `pcall(sirius.call, "http.get", "no-leading-slash");` // rejected by the capability
	const barePass = `{verdict="not_vulnerable", data={outcome="not_matched"}}`
	matchHeader := "--[[\n]]\n-- scribe: {\"match\":{\"protocols\":[\"tcp\"]}}\n"
	for name, tc := range map[string]struct {
		source  string
		outcome Outcome
		reason  string
		atHost  bool // recorded against the host, not the endpoint
	}{
		"finding":                           {covModule(covGet, `{verdict="vulnerable", data={outcome="matched"}, findings={{id="f",title="F",severity="low"}}}`), OutcomeFinding, "", false},
		"finding, verdict unknown":          {covModule(covGet, `{verdict="unknown", findings={{id="f",title="F",severity="low"}}}`), OutcomeFinding, "", false},
		"flat pass":                         {covModule(covGet, `{verdict="not_vulnerable", data={outcome="not_matched"}}`), OutcomeNotMatched, "", false},
		"nested pass":                       {covModule(covGet, `{verdict="unknown", data={assessment={outcome="not_matched"}, reason={code="valid"}}}`), OutcomeNotMatched, "", false},
		"pass the engine turns into a skip": {matchHeader + covModule(covGet, `{verdict="not_vulnerable", data={outcome="not_matched"}}`), OutcomeNotMatched, "", false},
		"inconclusive":                      {covModule(covGet, `{verdict="unknown", data={outcome="inconclusive", reason="probe_incomplete"}}`), OutcomeInconclusive, "probe_incomplete", false},
		"clean verdict, undecided outcome":  {covModule(covGet, `{verdict="not_vulnerable", data={outcome="inconclusive", reason="partial_reply"}}`), OutcomeInconclusive, "partial_reply", false},
		"nested unavailable":                {covModule(covGet, `{data={assessment={outcome="unavailable"}, reason={code="request_failed"}}}`), OutcomeInconclusive, "request_failed", false},
		"observed":                          {covModule(covGet, `{data={assessment={outcome="observed"}, reason={code="inventory_only"}}}`), OutcomeInconclusive, ReasonObservedOnly, false},
		"no outcome":                        {covModule(covGet, `{verdict="not_vulnerable", data={ok=true}}`), OutcomeInconclusive, ReasonNoOutcome, false},
		"nothing returned":                  {covModule(covGet, `{}`), OutcomeInconclusive, ReasonNoOutcome, false},
		"unknown outcome word":              {covModule(covGet, `{verdict="not_vulnerable", data={outcome="fine"}}`), OutcomeInconclusive, ReasonUnrecognised, false},
		"match without finding":             {covModule(covGet, `{verdict="unknown", data={outcome="matched"}}`), OutcomeInconclusive, ReasonUnconfirmedMatch, false},
		"review-only finding":               {covModule(covGet, `{verdict="unknown", data={outcome="matched"}, findings={{id="f",title="F",severity="low",metadata={review=true}}}}`), OutcomeInconclusive, ReasonUnconfirmedMatch, false},
		"clean after every call failed":     {covModule(unreachable, `{verdict="not_vulnerable", data={outcome="not_matched"}}`), OutcomeInconclusive, ReasonProbeFailed, false},
		"bare pass, one call failed":        {covModule(covGet+unreachable, barePass), OutcomeInconclusive, ReasonPartlyChecked, false},
		"bare pass, server error":           {covModule(`pcall(sirius.call, "http.get", "/busy")`, barePass), OutcomeInconclusive, ReasonPartlyChecked, false},
		"bare pass, reply cut short":        {covModule(`pcall(sirius.call, "http.get", "/large")`, barePass), OutcomeInconclusive, ReasonPartlyChecked, false},
		"bare pass, access refused":         {covModule(`pcall(sirius.call, "http.get", "/denied")`, barePass), OutcomeNotMatched, "", false},
		"detailed pass after a retry":       {covModule(unreachable+covGet, `{data={outcome="not_matched", method="GET"}}`), OutcomeNotMatched, "", false},
		"clean without contact":             {covModule("", `{verdict="not_vulnerable", data={outcome="not_matched"}}`), OutcomeNoEndpoint, ReasonNoMatchingService, true},
		"declined endpoint":                 {covModule("", `{data={outcome="not_assessed", reason="endpoint_mismatch"}}`), OutcomeNoEndpoint, ReasonNoMatchingService, true},
		"declined by settings":              {covModule("", `{data={outcome="not_assessed", reason="policy_disabled"}}`), OutcomeNoEndpoint, "policy_disabled", true},
		"rule did not match":                {`return { api_version = 1, rule = function() return false end, action = function() return {} end }`, OutcomeNoEndpoint, ReasonNoMatchingService, true},
		"error":                             {covModule(`error("boom 10.9.8.7")`, `{}`), OutcomeFailed, ReasonModuleError, false},
		"reason from the target":            {covModule(`local r = sirius.call("http.get", "/")`, `{data={outcome="inconclusive", reason="fileserver" .. r.status}}`), OutcomeInconclusive, ReasonUnspecified, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := newFixtureRepo(t)
			entry := repo.add("fixture", tc.source, nil)
			runner := newTestRunner(t, repo.catalog(nil), Options{MaxParallelHosts: 1})
			records, summary, err := runner.RunForHost(t.Context(), HostFacts{IP: ip, Ports: []PortFact{{Port: port, Protocol: "tcp", State: "open"}}}, Selection{IDs: []string{"fixture"}})
			if err != nil {
				t.Fatal(err)
			}
			want := Check{ModuleID: "fixture", Digest: entry["sha256"].(string)[:12], Port: port, Protocol: "tcp", Outcome: tc.outcome, Reason: tc.reason}
			if tc.atHost {
				want.Port, want.Protocol = 0, ""
			}
			if !slices.Equal(summary.Checks, []Check{want}) {
				t.Fatalf("checks = %+v, want %+v (summary %+v)", summary.Checks, want, summary)
			}
			if (len(records) > 0) != (tc.outcome == OutcomeFinding) {
				t.Fatalf("records = %+v for outcome %s", records, tc.outcome)
			}
		})
	}
}

func TestCoverageReportsFailureKinds(t *testing.T) {
	ip, port := covServer(t)
	repo := newFixtureRepo(t)
	repo.add("denied", covModule(covGet, `{verdict="not_vulnerable", data={outcome="not_matched"}}`), map[string]any{"capabilities": []string{}})
	repo.add("slow", loopModule, nil)
	repo.add("strict", covModule(covGet, `{}`), map[string]any{"policy_args": map[string]any{"level": map[string]any{"type": "integer", "min": 1, "max": 2}}})
	repo.add("good", covModule(covGet, `{data={outcome="not_matched"}}`), nil)
	runner := newTestRunner(t, repo.catalog(nil), Options{ScriptTimeout: 500 * time.Millisecond, CPU: 1 << 40})
	_, summary, err := runner.RunForHost(t.Context(), HostFacts{IP: ip, Ports: []PortFact{{Port: port}}}, Selection{
		IDs:        []string{"denied", "slow", "strict", "good", "gone"},
		PolicyArgs: ProfilePolicyArgs{"strict": {"level": json.RawMessage(`9`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, check := range summary.Checks {
		got[check.ModuleID] = fmt.Sprint(check.Outcome, " ", check.Reason)
	}
	for id, want := range map[string]string{
		"denied": "failed capability_missing", "slow": "failed timed_out", "strict": "failed settings_rejected",
		"good": "not_matched ", "gone": "failed module_missing",
	} {
		if got[id] != want {
			t.Errorf("%s = %q, want %q", id, got[id], want)
		}
	}
	if len(summary.Checks) != 5 {
		t.Fatalf("checks = %+v", summary.Checks)
	}
}

func TestCoverageOfCancelledRunNamesEveryModule(t *testing.T) {
	entered := make(chan struct{})
	var once atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if once.CompareAndSwap(false, true) {
			close(entered)
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	ip, port := endpoint(t, server)
	repo := newFixtureRepo(t)
	var ids []string
	for i := range 6 {
		id := fmt.Sprintf("m%d", i)
		ids = append(ids, id)
		repo.add(id, covModule(covGet, `{data={outcome="not_matched"}}`), nil)
	}
	runner := newTestRunner(t, repo.catalog(nil), Options{Concurrency: 1, HostConcurrency: 1})
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-entered; cancel() }()
	_, summary, _ := runner.RunForHost(ctx, HostFacts{IP: ip, Ports: []PortFact{{Port: int(port)}}}, Selection{IDs: ids})
	assertCancelled := func(checks []Check) {
		t.Helper()
		if len(checks) != len(ids) {
			t.Fatalf("checks = %+v", checks)
		}
		for i, check := range checks {
			if check.ModuleID != ids[i] || check.Outcome != OutcomeCancelled || check.Reason != ReasonScanCancelled {
				t.Fatalf("check %d = %+v", i, check)
			}
		}
	}
	assertCancelled(summary.Checks)
	if summary.Checks[0].Port != int(port) || summary.Checks[5].Port != 0 {
		t.Fatalf("only a check that made contact names its endpoint: %+v", summary.Checks)
	}

	// Cancelled while waiting for a host slot.
	busy := newTestRunner(t, repo.catalog(nil), Options{MaxParallelHosts: 1})
	busy.slots <- struct{}{}
	_, summary, err := busy.RunForHost(ctx, HostFacts{IP: ip, Ports: []PortFact{{Port: int(port)}}}, Selection{IDs: ids})
	if err == nil {
		t.Fatal("expected a cancelled run to report it did not start")
	}
	assertCancelled(summary.Checks)
}

func TestOperatorUDPEndpoint(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var packets atomic.Int32
	go func() {
		buffer := make([]byte, 64)
		for {
			_, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			packets.Add(1)
			_, _ = conn.WriteTo([]byte("pong"), from)
		}
	}()
	udpPort := conn.LocalAddr().(*net.UDPAddr).Port
	ip, tcpPort := covServer(t)

	source := covModule(`if target.protocol ~= "udp" then return {} end
	  assert(target.state == "open|filtered")
	  local ok, reply = pcall(sirius.call, "udp.exchange", {"ping"})`,
		`{data={outcome = ok and "not_matched" or "inconclusive", reason = not ok and "probe_incomplete" or nil}}`)
	settings := map[string]any{"endpoint_ip": map[string]any{"type": "host"}, "endpoint_port": map[string]any{"type": "integer", "min": 1, "max": 65535}}
	hints := func(protocols ...string) map[string]any {
		return map[string]any{"capabilities": []string{"udp.exchange", "http.get"}, "target_hints": map[string]any{"protocols": protocols}, "policy_args": settings}
	}
	repo := newFixtureRepo(t)
	repo.add("udp-only", source, hints("udp"))
	repo.add("both", source, hints("tcp", "udp"))
	repo.add("tcp-only", source, hints("tcp"))
	repo.add("both-over-tcp", `return { api_version = 1, rule = function(target) return target.protocol == "tcp" and target.port == 1 end, action = function() return {} end }`, hints("tcp", "udp"))
	repo.add("declines", covModule("", `{data={outcome="inconclusive", reason="routed_vantage_unconfirmed"}}`), hints("tcp", "udp"))
	repo.add("no-hints", source, map[string]any{"capabilities": []string{"udp.exchange"}, "policy_args": settings})
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	named := func(address string, port int) map[string]json.RawMessage {
		args := map[string]json.RawMessage{}
		if address != "" {
			args["endpoint_ip"] = json.RawMessage(`"` + address + `"`)
		}
		if port != 0 {
			args["endpoint_port"] = json.RawMessage(fmt.Sprint(port))
		}
		return args
	}
	tcp := []PortFact{{Port: tcpPort, Protocol: "tcp", State: "open"}}
	for _, tc := range []struct {
		name, id string
		args     map[string]json.RawMessage
		ports    []PortFact
		packets  int32
		outcome  Outcome
		reason   string
	}{
		{"udp module", "udp-only", named(ip, udpPort), tcp, 1, OutcomeNotMatched, ""},
		{"udp module, no open port", "udp-only", named(ip, udpPort), nil, 1, OutcomeNotMatched, ""},
		{"module for both", "both", named(ip, udpPort), tcp, 1, OutcomeNotMatched, ""},
		{"already observed as open", "udp-only", named(ip, udpPort), []PortFact{{Port: udpPort, Protocol: "udp", State: "open|filtered"}}, 1, OutcomeNotMatched, ""},
		{"tcp module", "tcp-only", named(ip, udpPort), tcp, 0, OutcomeNoEndpoint, ReasonPortNotOpen},
		{"module without hints", "no-hints", named(ip, udpPort), tcp, 0, OutcomeNoEndpoint, ReasonPortNotOpen},
		{"no settings", "udp-only", nil, tcp, 0, OutcomeNoEndpoint, ReasonPortNotSet},
		{"no address", "udp-only", named("", udpPort), tcp, 0, OutcomeNoEndpoint, ReasonAddressNotSet},
		{"another host", "udp-only", named("127.0.0.9", udpPort), tcp, 0, OutcomeNoEndpoint, ReasonOtherAddress},
		{"no open port", "tcp-only", nil, nil, 0, OutcomeNoEndpoint, ReasonNoOpenPorts},
		{"module for both declines udp, tcp port closed", "both-over-tcp", named(ip, udpPort), tcp, 0, OutcomeNoEndpoint, ReasonPortNotOpen},
		{"module declines the named endpoint", "declines", named(ip, udpPort), nil, 0, OutcomeNoEndpoint, "routed_vantage_unconfirmed"},
		{"module for both declines udp, nothing open", "both-over-tcp", named(ip, udpPort), nil, 0, OutcomeNoEndpoint, ReasonNoOpenPorts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packets.Store(0)
			_, summary, err := runner.RunForHost(t.Context(), HostFacts{IP: ip, Ports: tc.ports},
				Selection{IDs: []string{tc.id}, PolicyArgs: ProfilePolicyArgs{tc.id: tc.args}})
			if err != nil || len(summary.Checks) != 1 {
				t.Fatalf("err=%v summary=%+v", err, summary)
			}
			check := summary.Checks[0]
			if packets.Load() != tc.packets || check.Outcome != tc.outcome || check.Reason != tc.reason ||
				check.OperatorSelected != (tc.packets > 0) || (tc.packets > 0 && (check.Port != udpPort || check.Protocol != "udp")) {
				t.Fatalf("packets=%d check=%+v", packets.Load(), check)
			}
		})
	}
}

func TestCoverageWithoutPortScan(t *testing.T) {
	repo := newFixtureRepo(t)
	repo.add("web", covModule(covGet, `{data={outcome="not_matched"}}`), nil)
	repo.add("time", covModule("", `{}`), map[string]any{"target_hints": map[string]any{"protocols": []string{"udp"}}})
	runner := newTestRunner(t, repo.catalog(nil), Options{})
	for reason, want := range map[string]string{
		"":                    "no_endpoint no_open_ports",
		ReasonPortsNotScanned: "no_endpoint ports_not_scanned",
		ReasonPortScanFailed:  "failed port_scan_failed",
	} {
		_, summary, err := runner.RunForHost(t.Context(), HostFacts{IP: "127.0.0.1", NoPortsReason: reason}, Selection{IDs: []string{"web", "time"}})
		if err != nil || len(summary.Checks) != 2 {
			t.Fatalf("err=%v summary=%+v", err, summary)
		}
		if got := fmt.Sprint(summary.Checks[0].Outcome, " ", summary.Checks[0].Reason); got != want {
			t.Errorf("%q: got %q, want %q", reason, got, want)
		}
		if got := summary.Checks[1].Reason; got != ReasonPortNotSet { // needs no port scan
			t.Errorf("%q: UDP check reason = %q", reason, got)
		}
	}
}

// The data shapes are the ones the modules return with a clean outcome.
func TestPassNeedsEveryPartDecided(t *testing.T) {
	assessed := func(observed string) string {
		return `{assessment={outcome="not_matched", observations=` + observed + `}}`
	}
	for _, tc := range []struct{ name, id, settings, gap, clean string }{
		{"listed condition", "certificate-chain", `{"require_ordered_chain":true}`, assessed(`{unknown_conditions={"soon","chain-order"}}`), assessed(`{unknown_conditions={"soon","ca-leaf"}}`)},
		{"trust", "certificate-chain", ``, assessed(`{unknown_conditions={"untrusted"}}`), assessed(`{unknown_conditions={"revoked"}}`)},
		{"named condition", "smb-negotiate", `{"require_signing":true}`, assessed(`{conditions={signing_optional="unknown"}}`), assessed(`{conditions={signing_optional="not_matched", smb1="unknown"}}`)},
		{"session cookie not seen", "http-cookie-policy", `{"session_cookie_name":"SID"}`, assessed(`{conditions={secure="unknown"}}`), assessed(`{conditions={secure="not_matched", httponly="unknown"}}`)},
		{"error page", "http-cookie-policy", ``, assessed(`{response_status=503}`), assessed(`{response_status=404}`)},
		{"DANE elsewhere", "email-domain-policy", ``, assessed(`{dane={state="not_evaluated"}}`), assessed(`{dane={state="not_matched"}}`)},
		{"host key not read", "ssh-algorithms", ``, assessed(`{kex_completed=false}`), assessed(`{kex_completed=true}`)},
		{"proxy busy", "http-proxy-policy", ``, assessed(`{status=503, client_hop_encrypted=false}`), assessed(`{status=503, client_hop_encrypted=true}`)},
		{"unrecognised reply", "ntp-control", ``, `{outcome="not_matched", is_error=false}`, `{outcome="not_matched", is_error=true}`},
		{"IKEv1 refused these proposals", "ipsec-negotiation", `{"disallow_ikev1":true}`, `{outcome="not_matched", major_version=1}`, `{outcome="not_matched", major_version=2}`},
		{"broker unavailable", "mqtt-policy", ``, `{outcome="not_matched", observation={return_code=3}}`, `{outcome="not_matched", observation={return_code=5}}`},
		{"directory busy", "directory-policy", ``, `{outcome="not_matched", result_code=51}`, `{outcome="not_matched", result_code=50}`},
		{"no TLS handshake", "tls-negotiation", ``, assessed(`{probe_status={tls_modern="alert"}}`), assessed(`{probe_status={tls_modern="accepted", tls_rc4="alert"}}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, port := covServer(t)
			var settings map[string]json.RawMessage
			policy := map[string]any{}
			if tc.settings != "" {
				if err := json.Unmarshal([]byte(tc.settings), &settings); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range settings {
				policy[name] = map[string]any{"type": map[bool]string{true: "boolean", false: "identifier"}[string(value) == "true"]}
			}
			run := func(data string, args map[string]json.RawMessage) Check {
				repo := newFixtureRepo(t)
				repo.add(tc.id, covModule(covGet, `{data=`+data+`}`), map[string]any{"policy_args": policy})
				_, summary, err := newTestRunner(t, repo.catalog(nil), Options{}).RunForHost(t.Context(),
					HostFacts{IP: ip, Ports: []PortFact{{Port: port}}},
					Selection{IDs: []string{tc.id}, PolicyArgs: ProfilePolicyArgs{tc.id: args}})
				if err != nil || len(summary.Checks) != 1 {
					t.Fatalf("err=%v summary=%+v", err, summary)
				}
				return summary.Checks[0]
			}
			if check := run(tc.gap, settings); check.Outcome != OutcomeInconclusive || check.Reason != ReasonPartlyChecked {
				t.Errorf("gap = %+v", check)
			}
			if check := run(tc.clean, settings); check.Outcome != OutcomeNotMatched {
				t.Errorf("clean = %+v", check)
			}
			if settings != nil { // nobody asked for the undecided part
				if check := run(tc.gap, nil); check.Outcome != OutcomeNotMatched {
					t.Errorf("not asked = %+v", check)
				}
			}
		})
	}
}

func TestCapabilityReasonsAreCodes(t *testing.T) {
	for code := range capabilityReasons {
		if !reasonCodePattern.MatchString(code) || strings.Contains(code, "__") {
			t.Errorf("invalid code %q", code)
		}
	}
}
