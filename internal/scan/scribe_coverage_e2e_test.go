package scan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

// End-to-end proof of Scribe coverage: a scan message with a saved profile
// goes through admission, the worker pool, scanIP and markHostComplete, and
// the tests read only what the UI reads (the stored scan JSON), what the
// inventory API received and what arrived on loopback UDP sockets.
//
// testdata/scribe-coverage holds byte-exact copies of three public
// sirius-scripts modules and their manifest entries, from commit 74fcc85. Set
// SCRIBE_COVERAGE_SCRIPTS to a sirius-scripts checkout to run its modules.

const (
	coverageHost      = "127.0.0.1"
	coverageOtherHost = "127.0.0.2" // never contacted: only modules that do no I/O run there
	coverageLastHost  = "127.0.0.3" // never contacted: its scan never starts
	coverageTCPPort   = 18001       // reported open by the nmap fake, never contacted
)

// The stored JSON contract, declared here so the tests do not depend on the
// scanner's own types.
type storedCoverage struct {
	Version        int                    `json:"version"`
	Selected       int                    `json:"selected"`
	Hosts          int                    `json:"hosts"`
	Totals         map[string]int         `json:"totals"`
	Modules        []storedCoverageModule `json:"modules"`
	Unavailable    []string               `json:"unavailable"`
	ModulesOmitted int                    `json:"modules_omitted"`
	ChecksOmitted  int                    `json:"checks_omitted"`
}

type storedCoverageModule struct {
	ID      string         `json:"id"`
	Digest  string         `json:"digest"`
	Counts  map[string]int `json:"counts"`
	Reasons []struct {
		Outcome string `json:"outcome"`
		Code    string `json:"code"`
		Count   int    `json:"count"`
	} `json:"reasons"`
	Checks []storedCheck `json:"checks"`
}

type storedCheck struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Protocol         string `json:"protocol"`
	Outcome          string `json:"outcome"`
	Reason           string `json:"reason"`
	OperatorSelected bool   `json:"operator_selected"`
}

var coverageReasonCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// checks returns every check keyed by module, in a stable order.
func (c *storedCoverage) checks() map[string][]storedCheck {
	out := map[string][]storedCheck{}
	for _, module := range c.Modules {
		rows := slices.Clone(module.Checks)
		slices.SortFunc(rows, func(a, b storedCheck) int {
			if n := strings.Compare(a.Host, b.Host); n != 0 {
				return n
			}
			return a.Port - b.Port
		})
		out[module.ID] = rows
	}
	return out
}

// nonZero drops zero counts, which the contract allows either way.
func nonZero(counts map[string]int) map[string]int {
	out := maps.Clone(counts)
	maps.DeleteFunc(out, func(_ string, n int) bool { return n == 0 })
	return out
}

// verifyStoredCoverage checks what the contract promises for every scan.
func verifyStoredCoverage(t *testing.T, coverage *storedCoverage, rawSize int) {
	t.Helper()
	if coverage.Version != 1 || rawSize > 32<<10 {
		t.Errorf("coverage version %d, %d bytes", coverage.Version, rawSize)
	}
	total, shown := 0, 0
	for outcome, n := range coverage.Totals {
		if !slices.Contains([]string{"finding", "not_matched", "inconclusive", "no_endpoint", "failed", "cancelled"}, outcome) {
			t.Errorf("unknown outcome %q", outcome)
		}
		total += n
	}
	sums, seen := map[string]int{}, map[string]bool{}
	for _, module := range coverage.Modules {
		explained := map[string]int{}
		for _, reason := range module.Reasons {
			explained[reason.Outcome] += reason.Count
			if !coverageReasonCode.MatchString(reason.Code) {
				t.Errorf("%s: reason code %q", module.ID, reason.Code)
			}
		}
		for outcome, n := range module.Counts {
			sums[outcome] += n
			if outcome != "finding" && outcome != "not_matched" && explained[outcome] != n {
				t.Errorf("%s: %d %s checks, reasons explain %d", module.ID, n, outcome, explained[outcome])
			}
		}
		for _, check := range module.Checks {
			shown++
			key := fmt.Sprint(module.ID, check.Host, check.Port, check.Protocol)
			if seen[key] {
				t.Errorf("%s: duplicate check %+v", module.ID, check)
			}
			seen[key] = true
			if (check.Outcome == "finding" || check.Outcome == "not_matched") != (check.Reason == "") {
				t.Errorf("%s: outcome and reason disagree: %+v", module.ID, check)
			}
			// Only a check that contacted nothing may lack its endpoint.
			hostLevel := check.Port == 0
			if hostLevel != (check.Protocol == "") || (check.Outcome == "no_endpoint" && !hostLevel) ||
				(hostLevel && slices.Contains([]string{"finding", "not_matched", "inconclusive"}, check.Outcome)) {
				t.Errorf("%s: endpoint and outcome disagree: %+v", module.ID, check)
			}
		}
	}
	if coverage.ModulesOmitted != 0 || !maps.Equal(nonZero(sums), nonZero(coverage.Totals)) {
		t.Errorf("module counts %v, totals %v, modules omitted %d", sums, coverage.Totals, coverage.ModulesOmitted)
	}
	if shown+coverage.ChecksOmitted != total {
		t.Errorf("%d checks shown + %d omitted, totals say %d", shown, coverage.ChecksOmitted, total)
	}
}

// coverageTools replaces naabu and ping++. nmap runs through nmapScanWithConfig,
// because every host snapshot builds its own factory for that phase.
type coverageTools struct {
	alive   bool
	enum    map[string]sirius.Host
	enumErr error
}

func (*coverageTools) SetOptions(ScanOptions) {}
func (c *coverageTools) CreateTool(kind string) ScanStrategy {
	if kind == "vulnerability" {
		return &NmapStrategy{}
	}
	return coverageEnumeration{c.enum, c.enumErr}
}
func (c *coverageTools) CreateFingerprintTool() FingerprintStrategy {
	return coverageFingerprint{c.alive}
}

type coverageEnumeration struct {
	hosts map[string]sirius.Host
	err   error
}

func (e coverageEnumeration) Execute(ip string) (sirius.Host, error) { return e.hosts[ip], e.err }
func (e coverageEnumeration) ExecuteWithContext(_ context.Context, ip string) (sirius.Host, error) {
	return e.hosts[ip], e.err
}

type coverageFingerprint struct{ alive bool }

func (f coverageFingerprint) Fingerprint(string) (FingerprintResult, error) {
	return FingerprintResult{IsAlive: f.alive}, nil
}
func (f coverageFingerprint) FingerprintWithContext(context.Context, string) (FingerprintResult, error) {
	return FingerprintResult{IsAlive: f.alive}, nil
}

type coverageLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *coverageLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *coverageLog) lines(substring string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, line := range strings.Split(b.buf.String(), "\n") {
		if strings.Contains(line, substring) {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

type coverageLab struct {
	t         *testing.T
	sm        *ScanManager
	kv        *fakeKVStore
	tools     *coverageTools
	nmapHosts map[string]sirius.Host
	nmapErr   error
	onSubmit  func(SourcedHostRequest)
	logs      *coverageLog
	mu        sync.Mutex
	submitted []SourcedHostRequest
}

// newCoverageLab builds a scan manager like NewScanManager does, without its
// queue, logging service and module checkout.
func newCoverageLab(t *testing.T, workers int, options scribe.Options, modules map[string]scribeFixtureModule) *coverageLab {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	t.Setenv("PATH", t.TempDir()) // no external tool can run
	lab := &coverageLab{t: t, kv: &fakeKVStore{data: map[string]string{}}, logs: &coverageLog{}, nmapHosts: map[string]sirius.Host{
		coverageHost: tcpHost(coverageHost, coverageTCPPort),
	}}

	previousLogger, previousOutput, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(lab.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
		if t.Failed() {
			t.Logf("scanner log:\n%s", lab.logs.lines("cribe"))
		}
	})

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lab.mu.Lock()
		lab.submitted = append(lab.submitted, request)
		lab.mu.Unlock()
		if lab.onSubmit != nil {
			lab.onSubmit(request)
		}
	}))
	t.Cleanup(api.Close)

	base := useModuleRepo(t)
	writeScribeModules(t, base, modules)
	catalog := scribe.NewCatalog(base, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for id := range modules {
		if _, ok := catalog.Lookup(id); !ok {
			t.Fatalf("catalog rejected %s", id)
		}
	}
	runner, err := scribe.NewRunner(catalog, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)

	previousNmap := nmapScanWithConfig
	nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) { return lab.nmapHosts[c.Target], lab.nmapErr }
	t.Cleanup(func() { nmapScanWithConfig = previousNmap })

	ctx, cancel := context.WithCancel(context.Background())
	lab.sm = &ScanManager{
		ctx: ctx, cancel: cancel, kvStore: lab.kv, scanUpdater: NewScanUpdater(lab.kv), templateManager: NewTemplateManager(lab.kv),
		toolFactory: NewScanToolFactory(), apiBaseURL: api.URL, apiHTTPClient: api.Client(), logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	lab.sm.workerPool = NewWorkerPool(workers, lab.sm)
	lab.sm.workerPool.Start(ctx)
	// Runs first: nothing above may be torn down under a live worker.
	t.Cleanup(func() { cancel(); lab.sm.workerPool.Stop() })
	return lab
}

func tcpHost(ip string, ports ...int) sirius.Host {
	host := sirius.Host{IP: ip}
	for _, port := range ports {
		host.Ports = append(host.Ports, sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: "fixture"})
	}
	return host
}

// start saves the profile and delivers one scan message. Without fake tools the
// message goes to handleMessage itself. With them it takes the same steps,
// because handleMessage gives every run a factory of real tools.
func (lab *coverageLab) start(id, stateMode string, profile Template, targets ...string) {
	lab.t.Helper()
	ctx := context.Background()
	profile.ID, profile.Name, profile.Type = "coverage-profile", "Coverage profile", CustomTemplate
	if err := lab.sm.templateManager.CreateTemplate(ctx, &profile); err != nil {
		lab.t.Fatal(err)
	}
	message := ScanMessage{ID: id, Priority: 3, StateMode: stateMode, Options: ScanOptions{TemplateID: profile.ID}}
	for _, target := range targets {
		message.Targets = append(message.Targets, Target{Value: target, Type: SingleIP})
	}
	raw, err := json.Marshal(message)
	if err != nil {
		lab.t.Fatal(err)
	}
	if lab.tools == nil {
		if !slices.Equal(profile.ScanOptions.ScanTypes, []string{"vulnerability"}) {
			lab.t.Fatal("this profile would start real tools")
		}
		lab.sm.handleMessage(string(raw))
		return
	}
	decoded, err := decodeScanMessage(raw)
	if err != nil {
		lab.t.Fatal(err)
	}
	if err := lab.sm.validateScanMessage(&decoded); err != nil {
		lab.t.Fatal(err)
	}
	newRun := lab.sm.newScanRunWithTargets
	if stateMode == "keyed" {
		newRun = func(id string, targets []Target) (*ScanManager, error) {
			return lab.sm.newKeyedRunForSubjectWithTargets(id, "", targets)
		}
	}
	run, err := newRun(decoded.ID, decoded.Targets)
	if err != nil {
		lab.t.Fatal(err)
	}
	run.toolFactory = lab.tools
	run.handleScanMessage(decoded, lab.sm.templateManager.GetTemplate)
}

// cancel delivers the control message the UI's stop button sends.
func (lab *coverageLab) cancel(id, stateMode string) {
	raw, err := json.Marshal(ControlMessage{Action: "cancel", ScanID: id, StateMode: stateMode})
	if err != nil {
		lab.t.Error(err)
		return
	}
	lab.sm.handleControlMessage(string(raw))
}

// stored decodes the scan object the UI polls.
func (lab *coverageLab) stored(id, stateMode string) (store.ScanResult, *storedCoverage, int) {
	lab.t.Helper()
	key := "currentScan"
	if stateMode == "keyed" {
		key = "scan:" + id
	}
	value, err := lab.kv.GetValue(context.Background(), key)
	if err != nil {
		lab.t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(value.Message.Value)
	if err != nil {
		lab.t.Fatal(err)
	}
	var scan store.ScanResult
	if err := json.Unmarshal(data, &scan); err != nil {
		lab.t.Fatal(err)
	}
	var metadata map[string]json.RawMessage
	if raw := scan.SubScans["network"].Metadata; len(raw) > 0 {
		if err := json.Unmarshal(raw, &metadata); err != nil {
			lab.t.Fatal(err)
		}
	}
	raw, ok := metadata["scribe_coverage"]
	if !ok {
		return scan, nil, 0
	}
	if _, kept := metadata["inventory_reports"]; !kept || len(scan.SubScans) != 1 {
		lab.t.Errorf("coverage displaced other scan state: metadata %v, sub-scans %d", slices.Sorted(maps.Keys(metadata)), len(scan.SubScans))
	}
	var coverage storedCoverage
	if err := json.Unmarshal(raw, &coverage); err != nil {
		lab.t.Fatal(err)
	}
	return scan, &coverage, len(raw)
}

func (lab *coverageLab) waitFor(what, id, stateMode string, done func(store.ScanResult, *storedCoverage) bool) (store.ScanResult, *storedCoverage) {
	lab.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		scan, coverage, size := lab.stored(id, stateMode)
		if done(scan, coverage) {
			if coverage != nil {
				verifyStoredCoverage(lab.t, coverage, size)
			}
			return scan, coverage
		}
		if time.Now().After(deadline) {
			lab.t.Fatalf("timed out waiting for %s: status %q, coverage %+v", what, scan.Status, coverage)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// run delivers a scan and returns its state once completed.
func (lab *coverageLab) run(stateMode string, profile Template, targets ...string) (store.ScanResult, *storedCoverage) {
	lab.t.Helper()
	const id = "coverage-scan"
	lab.start(id, stateMode, profile, targets...)
	scan, coverage := lab.waitFor("completion", id, stateMode, func(scan store.ScanResult, _ *storedCoverage) bool { return scanIsTerminal(scan.Status) })
	if scan.Status != "completed" || scan.HostsCompleted != len(targets) {
		lab.t.Errorf("scan status %q with %d of %d hosts", scan.Status, scan.HostsCompleted, len(targets))
	}
	return scan, coverage
}

func (lab *coverageLab) submissions(source string) []SourcedHostRequest {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	var out []SourcedHostRequest
	for _, request := range lab.submitted {
		if source == "" || request.Source.Name == source {
			out = append(out, request)
		}
	}
	return out
}

// noUDPPortReported fails if the inventory API was told of any UDP port. An
// operator-selected endpoint was never observed as open.
func (lab *coverageLab) noUDPPortReported() {
	lab.t.Helper()
	for _, request := range lab.submissions("") {
		for _, port := range request.Host.Ports {
			if port.Protocol != "tcp" {
				lab.t.Errorf("%s reported %s port %d as %s", request.Source.Name, port.Protocol, port.Number, port.State)
			}
		}
		if len(request.Host.Services) != 0 {
			lab.t.Errorf("%s reported services %+v", request.Source.Name, request.Host.Services)
		}
	}
}

// expectChecks compares every recorded check of every module.
func expectChecks(t *testing.T, coverage *storedCoverage, want map[string][]storedCheck) {
	t.Helper()
	if coverage == nil {
		t.Fatal("no scribe_coverage recorded")
	}
	if got := coverage.checks(); !reflect.DeepEqual(got, want) {
		t.Errorf("checks\n got %+v\nwant %+v", got, want)
	}
	totals := map[string]int{}
	for _, rows := range want {
		for _, row := range rows {
			totals[row.Outcome]++
		}
	}
	if !maps.Equal(nonZero(coverage.Totals), totals) {
		t.Errorf("totals %v, want %v", coverage.Totals, totals)
	}
}

// udpResponder is a loopback UDP socket that records what it receives.
type udpResponder struct {
	port    int
	first   chan struct{}
	mu      sync.Mutex
	packets [][]byte
}

// startUDPResponder answers with reply(request); a nil reply stays silent.
func startUDPResponder(t *testing.T, conn net.PacketConn, reply func([]byte) []byte) *udpResponder {
	t.Helper()
	responder := &udpResponder{port: conn.LocalAddr().(*net.UDPAddr).Port, first: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			packet := bytes.Clone(buf[:n])
			responder.mu.Lock()
			responder.packets = append(responder.packets, packet)
			if len(responder.packets) == 1 {
				close(responder.first)
			}
			responder.mu.Unlock()
			if reply != nil {
				if answer := reply(packet); answer != nil {
					_, _ = conn.WriteTo(answer, peer)
				}
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return responder
}

func (r *udpResponder) received() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.packets)
}

func listenLoopbackUDP(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp4", coverageHost+":0")
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// closedUDPPort returns a loopback port nothing listens on.
func closedUDPPort(t *testing.T) int {
	t.Helper()
	conn := listenLoopbackUDP(t)
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// Reply builders. The DTLS ones follow internal/scribe/dtls_ike_test.go.

// ntpReadvarReply is a mode 6 READVAR response with sequence 1.
func ntpReadvarReply(isError bool) func([]byte) []byte {
	return func([]byte) []byte {
		if isError {
			return []byte{0x16, 0xc2, 0, 1, 0, 4, 0, 0, 0, 0, 0, 0}
		}
		return []byte{0x16, 0x82, 0, 1, 0x06, 0x15, 0, 0, 0, 0, 0, 0}
	}
}

func dtlsRecord(contentType byte, sequence byte, fragment []byte) []byte {
	record := []byte{contentType, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, sequence}
	return append(binary.BigEndian.AppendUint16(record, uint16(len(fragment))), fragment...)
}

func dtlsHandshake(kind, sequence byte, body []byte) []byte {
	n := len(body)
	return append([]byte{kind, 0, byte(n >> 8), byte(n), 0, sequence, 0, 0, 0, 0, byte(n >> 8), byte(n)}, body...)
}

// dtls10Reply asks for a cookie and then accepts DTLS 1.0.
func dtls10Reply(request []byte) []byte {
	const hello = 13 + 12 // record and handshake headers
	if len(request) < hello+36 {
		return nil
	}
	cookie := "loopback-cookie"
	if cookieLength := request[hello+35+int(request[hello+34])]; cookieLength == 0 {
		return dtlsRecord(22, 0, dtlsHandshake(3, 0, append([]byte{0xfe, 0xff, byte(len(cookie))}, cookie...)))
	}
	body := append([]byte{0xfe, 0xff}, make([]byte, 32)...)
	return dtlsRecord(22, 1, dtlsHandshake(2, 1, append(body, 0, 0, 0x2f, 0)))
}

// dtls12Reply answers with a DTLS 1.2 ServerHello.
func dtls12Reply([]byte) []byte {
	body := append([]byte{0xfe, 0xfd}, make([]byte, 32)...)
	return dtlsRecord(22, 0, dtlsHandshake(2, 0, append(body, 0, 0, 0x2f, 0)))
}

// dtlsAlertReply refuses the version (protocol_version, 70).
func dtlsAlertReply([]byte) []byte { return dtlsRecord(21, 0, []byte{2, 70}) }

// ikeAcceptReply accepts the offered transform: the SA payload is echoed with
// a responder cookie, as a Main Mode responder does.
func ikeAcceptReply(request []byte) []byte {
	if len(request) < 28 {
		return nil
	}
	reply := bytes.Clone(request)
	copy(reply[8:16], "respondr")
	return reply
}

// ikeRefuseReply is an IKEv1 NO-PROPOSAL-CHOSEN notification.
func ikeRefuseReply(request []byte) []byte {
	if len(request) < 28 {
		return nil
	}
	reply := append(bytes.Clone(request[:8]), "respondr"...)
	reply = append(reply, 11, 0x10, 5, 0, 0, 0, 0, 0, 0, 0, 0, 40)
	return append(reply, 0, 0, 0, 12, 0, 0, 0, 1, 1, 0, 0, 14)
}

// ikev2Reply is an IKEv2-only responder's INVALID-MAJOR-VERSION notification.
func ikev2Reply(request []byte) []byte {
	if len(request) < 28 {
		return nil
	}
	reply := append(bytes.Clone(request[:8]), make([]byte, 8)...)
	reply = append(reply, 41, 0x20, 34, 0x20, 0, 0, 0, 0, 0, 0, 0, 36)
	return append(reply, 0, 0, 0, 8, 0, 0, 0, 5)
}

var udpModuleIDs = []string{"dtls-negotiation", "ipsec-negotiation", "ntp-control"}

// realUDPModules loads the three modules exactly as published. The catalog
// verifies their SHA-256 against the manifest entry.
func realUDPModules(t *testing.T) map[string]scribeFixtureModule {
	t.Helper()
	root := os.Getenv("SCRIBE_COVERAGE_SCRIPTS")
	if root == "" {
		root = filepath.Join("testdata", "scribe-coverage")
	}
	data, err := os.ReadFile(filepath.Join(root, scribe.ModuleDir, scribe.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Modules map[string]map[string]any `json:"modules"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	modules := map[string]scribeFixtureModule{}
	for _, id := range udpModuleIDs {
		entry := manifest.Modules[id]
		if entry == nil {
			t.Fatalf("%s has no module %s", root, id)
		}
		source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(entry["path"].(string))))
		if err != nil {
			t.Fatal(err)
		}
		if _, declared := entry["severity"]; !declared {
			entry["severity"] = "" // not the fixture default
		}
		modules[id] = scribeFixtureModule{source: string(source), extra: entry}
	}
	return modules
}

func policyArgs(t *testing.T, settings map[string]map[string]any) scribe.ProfilePolicyArgs {
	t.Helper()
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	var args scribe.ProfilePolicyArgs
	if err := json.Unmarshal(data, &args); err != nil {
		t.Fatal(err)
	}
	return args
}

// udpProfile selects the three modules, each with its own port on endpointIP.
func udpProfile(t *testing.T, endpointIP string, ports map[string]int) Template {
	t.Helper()
	profile := Template{ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: fmt.Sprint(coverageTCPPort)}}
	settings := map[string]map[string]any{}
	for _, id := range udpModuleIDs {
		profile.EnabledScripts = append(profile.EnabledScripts, "scribe:"+id)
		settings[id] = map[string]any{"endpoint_ip": endpointIP, "endpoint_port": ports[id]}
	}
	settings["ntp-control"]["vantage_class"] = "loopback"
	settings["ipsec-negotiation"]["vantage_class"] = "loopback"
	settings["ipsec-negotiation"]["policy_id"] = "coverage-policy"
	settings["ipsec-negotiation"]["disallow_ikev1"] = true
	profile.ScribePolicyArgs = policyArgs(t, settings)
	return profile
}

func startUDPResponders(t *testing.T, replies map[string]func([]byte) []byte) (map[string]*udpResponder, map[string]int) {
	t.Helper()
	responders, ports := map[string]*udpResponder{}, map[string]int{}
	for _, id := range udpModuleIDs {
		responders[id] = startUDPResponder(t, listenLoopbackUDP(t), replies[id])
		ports[id] = responders[id].port
	}
	return responders, ports
}

func packetCounts(responders map[string]*udpResponder) map[string]int {
	counts := map[string]int{}
	for id, responder := range responders {
		counts[id] = len(responder.received())
	}
	return counts
}

// Case 1: each published UDP module reaches its responder and decides. The
// engine marks a clean DTLS or IKE verdict as skipped, because those modules
// declare no product; coverage must still record the pass.
func TestScribeCoverageUDPModulesReachTheirEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name, stateMode, outcome string
		replies                  map[string]func([]byte) []byte
		packets                  map[string]int
		vids                     []string
	}{
		{"weak services", "", "finding", map[string]func([]byte) []byte{
			"ntp-control": ntpReadvarReply(false), "dtls-negotiation": dtls10Reply, "ipsec-negotiation": ikeAcceptReply,
		}, map[string]int{"ntp-control": 1, "dtls-negotiation": 2, "ipsec-negotiation": 3}, []string{
			"SCRIBE-DTLS-NEGOTIATION-DTLS10", "SCRIBE-IPSEC-NEGOTIATION-IKEV1", "SCRIBE-IPSEC-NEGOTIATION-MAIN-DES",
			"SCRIBE-IPSEC-NEGOTIATION-MODP1", "SCRIBE-IPSEC-NEGOTIATION-MODP2", "SCRIBE-NTP-CONTROL-MODE6",
		}},
		{"refusing services", "keyed", "not_matched", map[string]func([]byte) []byte{
			"ntp-control": ntpReadvarReply(true), "dtls-negotiation": dtlsAlertReply, "ipsec-negotiation": ikeRefuseReply,
		}, map[string]int{"ntp-control": 1, "dtls-negotiation": 1, "ipsec-negotiation": 5}, nil},
		{"current versions only", "", "not_matched", map[string]func([]byte) []byte{
			"ntp-control": ntpReadvarReply(true), "dtls-negotiation": dtls12Reply, "ipsec-negotiation": ikev2Reply,
		}, map[string]int{"ntp-control": 1, "dtls-negotiation": 1, "ipsec-negotiation": 1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modules := realUDPModules(t)
			lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{}, modules)
			responders, ports := startUDPResponders(t, tc.replies)
			scan, coverage := lab.run(tc.stateMode, udpProfile(t, coverageHost, ports), coverageHost)

			packets := packetCounts(responders)
			t.Logf("scan %s; UDP packets received %v; scribe submissions %d", scan.Status, packets, len(lab.submissions(scribe.SourceName)))
			if !maps.Equal(packets, tc.packets) {
				t.Errorf("UDP packets received %v, want %v", packets, tc.packets)
			}
			for id, prefix := range map[string]string{
				"ntp-control": "\x16\x02\x00\x01", "dtls-negotiation": "\x16\xfe\xff",
			} {
				for _, packet := range responders[id].received() {
					if !bytes.HasPrefix(packet, []byte(prefix)) {
						t.Errorf("%s received %x", id, packet)
					}
				}
			}

			var vids []string
			for _, request := range lab.submissions(scribe.SourceName) {
				if request.Host.IP != coverageHost {
					t.Errorf("findings submitted for %s", request.Host.IP)
				}
				for _, vuln := range request.Host.Vulnerabilities {
					vids = append(vids, vuln.VID)
					id, _ := vuln.Metadata["module_id"].(string)
					if vuln.Metadata["protocol"] != "udp" || vuln.Metadata["port"] != float64(ports[id]) {
						t.Errorf("%s recorded at %v/%v", vuln.VID, vuln.Metadata["port"], vuln.Metadata["protocol"])
					}
				}
			}
			slices.Sort(vids)
			if !slices.Equal(vids, tc.vids) || len(scan.Vulnerabilities) != len(tc.vids) {
				t.Errorf("findings %q (%d stored), want %q", vids, len(scan.Vulnerabilities), tc.vids)
			}
			lab.noUDPPortReported()

			want := map[string][]storedCheck{}
			for _, id := range udpModuleIDs {
				want[id] = []storedCheck{{Host: coverageHost, Port: ports[id], Protocol: "udp", Outcome: tc.outcome, OperatorSelected: true}}
			}
			if tc.name == "refusing services" {
				// It answers in IKEv1 and refuses these proposals, which does not show that IKEv1 is off.
				want["ipsec-negotiation"][0].Outcome, want["ipsec-negotiation"][0].Reason = "inconclusive", "partly_checked"
			}
			expectChecks(t, coverage, want)
			if coverage.Selected != 3 || coverage.Hosts != 1 {
				t.Errorf("selected %d on %d hosts", coverage.Selected, coverage.Hosts)
			}
			for _, module := range coverage.Modules {
				if sum := modules[module.ID].extra["sha256"].(string); module.Digest != sum[:12] {
					t.Errorf("%s digest %q, want %q", module.ID, module.Digest, sum[:12])
				}
			}
		})
	}
}

// Case 2: without an answer nothing is claimed about the endpoint. A silent
// module waits 2 s (DTLS), 3 s (NTP) or 4 s (IKE); the probes fix those limits,
// so the three run side by side here.
func TestScribeCoverageUDPWithoutAnswerIsInconclusive(t *testing.T) {
	for _, silent := range []bool{true, false} {
		t.Run(map[bool]string{true: "silent socket", false: "closed port"}[silent], func(t *testing.T) {
			lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{HostConcurrency: 3}, realUDPModules(t))
			var responders map[string]*udpResponder
			ports := map[string]int{}
			if silent {
				responders, ports = startUDPResponders(t, nil)
			} else {
				for _, id := range udpModuleIDs {
					ports[id] = closedUDPPort(t)
				}
			}
			scan, coverage := lab.run("", udpProfile(t, coverageHost, ports), coverageHost)
			for id, n := range packetCounts(responders) {
				if n != 1 {
					t.Errorf("%s sent %d packets to a silent socket, want 1", id, n)
				}
			}
			if got := lab.submissions(scribe.SourceName); len(got) != 0 || len(scan.Vulnerabilities) != 0 {
				t.Errorf("submitted %+v, stored %+v", got, scan.Vulnerabilities)
			}
			lab.noUDPPortReported()
			want := map[string][]storedCheck{}
			for id, reason := range map[string]string{
				"ntp-control": "probe_incomplete", "dtls-negotiation": "dtls_probe_incomplete", "ipsec-negotiation": "ike_probe_incomplete",
			} {
				want[id] = []storedCheck{{Host: coverageHost, Port: ports[id], Protocol: "udp", Outcome: "inconclusive", Reason: reason, OperatorSelected: true}}
			}
			expectChecks(t, coverage, want)
		})
	}
}

// Fixture modules that decide without any I/O. The ones for TCP look at one
// port only, like a service rule does.
func staticModule(rule, action string) scribeFixtureModule {
	return scribeFixtureModule{source: fmt.Sprintf(`return {
  api_version = 1,
  rule = function(target, args) return %s end,
  action = function(target, args) %s end,
}`, rule, action)}
}

const (
	matchTCP    = `target.protocol == "tcp"`
	passAction  = `return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }`
	matchAction = `return { verdict = "vulnerable", data = { outcome = "matched" }, findings = {
    { id = "exposed", title = "Fixture exposed", severity = "medium", evidence = "fixture", metadata = { evidence_class = "observed" } } } }`
)

// withContact probes the endpoint before deciding. A module that contacted
// nothing has observed nothing, so its pass would be recorded as no_endpoint.
func withContact(action string) string { return `sirius.call("http.get", "/"); ` + action }

func matchTCPPort(port int) string { return fmt.Sprintf(`%s and target.port == %d`, matchTCP, port) }

// endpointPolicy declares endpoint settings and a protocol like the published modules.
func endpointPolicy(protocol string) map[string]any {
	return map[string]any{
		"target_hints": map[string]any{"protocols": []string{protocol}},
		"policy_args": map[string]any{
			"endpoint_ip":   map[string]any{"type": "host"},
			"endpoint_port": map[string]any{"type": "integer", "min": 1, "max": 65535},
		},
	}
}

// Case 3: a profile of TCP modules, one of which names an endpoint port, sends
// no UDP and submits what it did before coverage existed. The golden file was
// recorded from the scanner at commit 381f7d6.
func TestScribeCoverageTCPOnlyProfileIsUnchanged(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Fixture-Widget-Channel", "legacy")
		w.Header().Set("X-Fixture-Widget-Build", "broken-1")
		_, _ = w.Write([]byte("<html>fixture-widget-console</html>"))
	}))
	// The UDP socket sits on the very port the TCP endpoint uses.
	var udp net.PacketConn
	for attempt := 0; udp == nil; attempt++ {
		var err error
		if udp, err = net.ListenPacket("udp4", server.Listener.Addr().String()); err == nil {
			break
		}
		if attempt == 20 {
			t.Fatal(err)
		}
		server.Listener.Close()
		if server.Listener, err = net.Listen("tcp4", coverageHost+":0"); err != nil {
			t.Fatal(err)
		}
	}
	server.Start()
	defer server.Close()
	responder := startUDPResponder(t, udp, nil)

	policy := staticModule(matchTCP+` and target.ip == args.endpoint_ip and target.port == args.endpoint_port`, matchAction)
	policy.extra = endpointPolicy("tcp")
	lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{}, map[string]scribeFixtureModule{
		"tcp-widget": {source: fixtureWidgetSource(t), extra: map[string]any{"cve": []string{"CVE-2099-0042"}, "severity": "high"}},
		"tcp-policy": policy,
		"tcp-pass":   staticModule(matchTCP, withContact(passAction)),
	})
	host := tcpHost(coverageHost, responder.port)
	host.Ports[0].ServiceName, host.Ports[0].ServiceProduct = "http", "FixtureWidget"
	lab.nmapHosts[coverageHost] = host
	scan, coverage := lab.run("", Template{
		EnabledScripts: []string{"scribe:tcp-widget", "scribe:tcp-policy", "scribe:tcp-pass"},
		ScribePolicyArgs: policyArgs(t, map[string]map[string]any{
			"tcp-policy": {"endpoint_ip": coverageHost, "endpoint_port": responder.port},
		}),
		ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: fmt.Sprint(responder.port)},
	}, coverageHost)

	if packets := responder.received(); len(packets) != 0 {
		t.Errorf("TCP-only profile sent %d UDP packets: %x", len(packets), packets)
	}
	submitted := lab.submissions("")
	for i := range submitted {
		submitted[i].Source.Version = "version"
		submitted[i].Source.Config = "config"
		// Scripts of one host run side by side, so records arrive in any order.
		slices.SortFunc(submitted[i].Host.Vulnerabilities, func(a, b sirius.Vulnerability) int { return strings.Compare(a.VID, b.VID) })
	}
	slices.SortFunc(scan.Vulnerabilities, func(a, b store.VulnerabilitySummary) int { return strings.Compare(a.ID, b.ID) })
	got := goldenJSON(t, responder.port, map[string]any{
		"status": scan.Status, "hosts": scan.Hosts, "vulnerabilities": scan.Vulnerabilities, "submissions": submitted,
	})
	want, err := os.ReadFile(filepath.Join("testdata", "scribe-coverage", "tcp-only.golden.json"))
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("results changed (read golden: %v), got:\n%s", err, got)
	}
	// Last: this part needs coverage, the rest also holds without it.
	check := func(outcome string) []storedCheck {
		return []storedCheck{{Host: coverageHost, Port: responder.port, Protocol: "tcp", Outcome: outcome}}
	}
	expectChecks(t, coverage, map[string][]storedCheck{
		"tcp-widget": check("finding"), "tcp-policy": check("finding"), "tcp-pass": check("not_matched"),
	})
}

// goldenJSON encodes value with the ephemeral port replaced by 1.
func goldenJSON(t *testing.T, port int, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	var replace func(any) any
	replace = func(value any) any {
		switch v := value.(type) {
		case map[string]any:
			for key := range v {
				v[key] = replace(v[key])
			}
		case []any:
			for i := range v {
				v[i] = replace(v[i])
			}
		case float64:
			if v == float64(port) {
				return 1
			}
		}
		return value
	}
	data, err = json.MarshalIndent(replace(decoded), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// Case 4: one scan with every outcome a finished scan can have. Cancelled
// needs a scan that stops early: see the next test.
func TestScribeCoverageRecordsEveryOutcome(t *testing.T) {
	var ports []int
	for range 2 {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()
		ports = append(ports, server.Listener.Addr().(*net.TCPAddr).Port)
	}
	slices.Sort(ports)
	portA, portB := ports[0], ports[1]
	ntp := startUDPResponder(t, listenLoopbackUDP(t), ntpReadvarReply(false))
	const namedEndpoint = ` and target.ip == args.endpoint_ip and target.port == args.endpoint_port`
	udp := staticModule(`target.protocol == "udp"`+namedEndpoint, `sirius.call("net.legacy_probe", { protocol = "ntp_mode6" }); `+matchAction)
	udp.extra = endpointPolicy("udp")
	udp.extra["capabilities"] = []string{"net.legacy_probe"}
	tcpPolicy := staticModule(matchTCP+namedEndpoint, withContact(matchAction))
	tcpPolicy.extra = endpointPolicy("tcp")
	modules := map[string]scribeFixtureModule{
		"fx-finding":        staticModule(matchTCPPort(portA), withContact(matchAction)),
		"fx-pass":           staticModule(matchTCP, withContact(passAction)),
		"fx-undecided":      staticModule(matchTCPPort(portB), withContact(`return { verdict = "unknown", data = { outcome = "inconclusive", reason = "no_reply" } }`)),
		"fx-no-outcome":     staticModule(matchTCPPort(portA), withContact(`return { data = { ok = true } }`)),
		"fx-error":          staticModule(matchTCP, withContact(`error("fixture failure")`)),
		"fx-no-match":       staticModule("false", passAction),
		"fx-declined":       staticModule(matchTCPPort(portA), `return { verdict = "unknown", data = { outcome = "inconclusive", reason = "policy_disabled" } }`),
		"fx-tcp-closed":     tcpPolicy,
		"fx-udp":            udp,
		"fx-udp-no-port":    udp,
		"fx-udp-no-address": udp,
	}
	lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{}, modules)
	lab.nmapHosts[coverageHost] = tcpHost(coverageHost, portA, portB)
	lab.nmapHosts[coverageOtherHost] = sirius.Host{IP: coverageOtherHost}
	closed := closedUDPPort(t)
	profile := Template{
		EnabledScripts: []string{"scribe:retired-module"},
		ScribePolicyArgs: policyArgs(t, map[string]map[string]any{
			"fx-udp":            {"endpoint_ip": coverageHost, "endpoint_port": ntp.port},
			"fx-udp-no-port":    {"endpoint_ip": coverageHost},
			"fx-udp-no-address": {"endpoint_port": ntp.port},
			"fx-tcp-closed":     {"endpoint_ip": coverageHost, "endpoint_port": closed},
		}),
		ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: fmt.Sprintf("%d,%d", portA, portB)},
	}
	for _, id := range slices.Sorted(maps.Keys(modules)) {
		profile.EnabledScripts = append(profile.EnabledScripts, "scribe:"+id)
	}
	scan, coverage := lab.run("", profile, coverageHost, coverageOtherHost)

	tcp := func(port int, outcome, reason string) storedCheck {
		return storedCheck{Host: coverageHost, Port: port, Protocol: "tcp", Outcome: outcome, Reason: reason}
	}
	none := func(host, reason string) storedCheck {
		return storedCheck{Host: host, Outcome: "no_endpoint", Reason: reason}
	}
	idle := none(coverageOtherHost, "no_open_ports")
	expectChecks(t, coverage, map[string][]storedCheck{
		"fx-finding":    {tcp(portA, "finding", ""), idle},
		"fx-pass":       {tcp(portA, "not_matched", ""), tcp(portB, "not_matched", ""), idle},
		"fx-undecided":  {tcp(portB, "inconclusive", "no_reply"), idle},
		"fx-no-outcome": {tcp(portA, "inconclusive", "no_outcome"), idle},
		"fx-error":      {tcp(portA, "failed", "module_error"), tcp(portB, "failed", "module_error"), idle},
		"fx-no-match":   {none(coverageHost, "no_matching_service"), idle},
		"fx-udp": {{Host: coverageHost, Port: ntp.port, Protocol: "udp", Outcome: "finding", OperatorSelected: true},
			none(coverageOtherHost, "other_address")},
		"fx-udp-no-port":    {none(coverageHost, "port_not_set"), none(coverageOtherHost, "other_address")},
		"fx-udp-no-address": {none(coverageHost, "address_not_set"), none(coverageOtherHost, "address_not_set")},
		"fx-declined":       {none(coverageHost, "policy_disabled"), idle},
		"fx-tcp-closed":     {none(coverageHost, "port_not_open"), none(coverageOtherHost, "other_address")},
	})
	if coverage.Selected != 12 || coverage.Hosts != 2 || !slices.Equal(coverage.Unavailable, []string{"retired-module"}) {
		t.Errorf("selected %d, hosts %d, unavailable %q", coverage.Selected, coverage.Hosts, coverage.Unavailable)
	}
	if len(scan.Vulnerabilities) != 2 {
		t.Errorf("stored findings %+v", scan.Vulnerabilities)
	}
	if packets := ntp.received(); len(packets) != 1 {
		t.Errorf("%d UDP packets, want one from fx-udp", len(packets))
	}
	lab.noUDPPortReported()
}

// Case 5: stopping a scan keeps what was recorded and marks what was cut off.
func TestScribeCoverageSurvivesCancellation(t *testing.T) {
	for _, stateMode := range []string{"", "keyed"} {
		t.Run("state mode "+map[string]string{"": "legacy", "keyed": "keyed"}[stateMode], func(t *testing.T) {
			server := httptest.NewServer(http.NotFoundHandler())
			defer server.Close()
			tcpPort := server.Listener.Addr().(*net.TCPAddr).Port
			// Finds something on the first host without contacting it, and
			// probes and passes the second.
			fixture := staticModule(matchTCP, fmt.Sprintf(`if target.ip ~= %q then %s end; %s`, coverageHost, matchAction, withContact(passAction)))
			modules := map[string]scribeFixtureModule{
				"fx-first": fixture, "fx-later": fixture,
				"ntp-control": realUDPModules(t)["ntp-control"],
			}
			// One worker takes the hosts in order, one script at a time the checks.
			lab := newCoverageLab(t, 1, scribe.Options{Concurrency: 1}, modules)
			for _, ip := range []string{coverageOtherHost, coverageHost, coverageLastHost} {
				lab.nmapHosts[ip] = tcpHost(ip, tcpPort)
			}
			silent := startUDPResponder(t, listenLoopbackUDP(t), nil)
			const id = "cancelled-scan"
			lab.start(id, stateMode, Template{
				EnabledScripts: []string{"scribe:fx-first", "scribe:ntp-control", "scribe:fx-later"},
				ScribePolicyArgs: policyArgs(t, map[string]map[string]any{
					"ntp-control": {"endpoint_ip": coverageHost, "endpoint_port": silent.port, "vantage_class": "loopback"},
				}),
				ScanOptions: TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: fmt.Sprint(tcpPort)},
			}, coverageOtherHost, coverageHost, coverageLastHost)

			select {
			case <-silent.first:
			case <-time.After(10 * time.Second):
				t.Fatal("the NTP check never reached its endpoint")
			}
			_, before := lab.waitFor("the first host", id, stateMode, func(_ store.ScanResult, c *storedCoverage) bool {
				return c != nil && c.Hosts == 1
			})
			found := storedCheck{Host: coverageOtherHost, Port: tcpPort, Protocol: "tcp", Outcome: "finding"}
			passed := storedCheck{Host: coverageHost, Port: tcpPort, Protocol: "tcp", Outcome: "not_matched"}
			elsewhere := storedCheck{Host: coverageOtherHost, Outcome: "no_endpoint", Reason: "other_address"}
			expectChecks(t, before, map[string][]storedCheck{
				"fx-first": {found}, "ntp-control": {elsewhere}, "fx-later": {found},
			})

			stopped := time.Now()
			lab.cancel(id, stateMode)
			_, coverage := lab.waitFor("the interrupted host", id, stateMode, func(_ store.ScanResult, c *storedCoverage) bool {
				return c != nil && c.Hosts == 2
			})
			if waited := time.Since(stopped); waited > 2*time.Second {
				t.Errorf("the interrupted host was recorded after %s", waited)
			}
			expectChecks(t, coverage, map[string][]storedCheck{
				"fx-first": {passed, found},
				// Never started: it reached no endpoint.
				"fx-later": {{Host: coverageHost, Outcome: "cancelled", Reason: "scan_cancelled"}, found},
				"ntp-control": {{Host: coverageHost, Port: silent.port, Protocol: "udp", Outcome: "cancelled",
					Reason: "scan_cancelled", OperatorSelected: true}, elsewhere},
			})

			// Once every worker is idle nothing may have revived the scan.
			lab.sm.workerPool.Stop()
			scan, final, _ := lab.stored(id, stateMode)
			network := scan.SubScans["network"]
			if scan.Status != "cancelled" || network.Status != "cancelled" || scan.HostsCompleted != 1 || network.Progress.Total != 3 {
				t.Errorf("status %q/%q, %d of %d hosts", scan.Status, network.Status, scan.HostsCompleted, network.Progress.Total)
			}
			if len(scan.Vulnerabilities) != 2 {
				t.Errorf("findings of the finished host: %+v", scan.Vulnerabilities)
			}
			if !reflect.DeepEqual(final, coverage) {
				t.Errorf("coverage changed after the stop: %+v", final)
			}
		})
	}
}

// Cases 6 and 7: which hosts a configured UDP endpoint is tried on.
func TestScribeCoverageUDPEndpointSelection(t *testing.T) {
	bare := map[string]sirius.Host{coverageHost: {IP: coverageHost}}
	for _, tc := range []struct {
		name, endpointIP string
		scanTypes        []string
		portRange        string
		tools            *coverageTools
		nmapHosts        map[string]sirius.Host
		want             storedCheck
	}{
		{name: "live host without open TCP ports or port range", endpointIP: coverageHost,
			scanTypes: []string{"fingerprint", "enumeration", "vulnerability"}, tools: &coverageTools{alive: true}, nmapHosts: bare,
			want: storedCheck{Outcome: "finding", OperatorSelected: true}},
		{name: "enumeration found nothing and there is no port range", endpointIP: coverageHost,
			scanTypes: []string{"enumeration", "vulnerability"}, tools: &coverageTools{enum: bare}, nmapHosts: bare,
			want: storedCheck{Outcome: "finding", OperatorSelected: true}},
		{name: "host answered no probe", endpointIP: coverageHost,
			scanTypes: []string{"fingerprint", "enumeration", "vulnerability"}, tools: &coverageTools{},
			want: storedCheck{Outcome: "finding", OperatorSelected: true}},
		{name: "profile without the vulnerability phase", endpointIP: coverageHost,
			scanTypes: []string{"enumeration"}, tools: &coverageTools{enum: map[string]sirius.Host{coverageHost: tcpHost(coverageHost, coverageTCPPort)}},
			want: storedCheck{Outcome: "no_endpoint", Reason: "vulnerability_phase_off"}},
		{name: "endpoint on another host", endpointIP: "192.0.2.10",
			scanTypes: []string{"vulnerability"}, portRange: fmt.Sprint(coverageTCPPort),
			nmapHosts: map[string]sirius.Host{coverageHost: tcpHost(coverageHost, coverageTCPPort)},
			want:      storedCheck{Outcome: "no_endpoint", Reason: "other_address"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{}, realUDPModules(t))
			lab.tools, lab.nmapHosts = tc.tools, tc.nmapHosts
			responders, ports := startUDPResponders(t, map[string]func([]byte) []byte{
				"ntp-control": ntpReadvarReply(false), "dtls-negotiation": dtls10Reply, "ipsec-negotiation": ikeAcceptReply,
			})
			profile := udpProfile(t, tc.endpointIP, ports)
			profile.ScanOptions = TemplateOptions{ScanTypes: tc.scanTypes, PortRange: tc.portRange}
			_, coverage := lab.run("", profile, coverageHost)

			reached := tc.want.Outcome == "finding"
			want := map[string][]storedCheck{}
			for id, responder := range responders {
				if n := len(responder.received()); (n > 0) != reached {
					t.Errorf("%s received %d packets", id, n)
				}
				check := tc.want
				check.Host = coverageHost
				if reached {
					check.Port, check.Protocol = responder.port, "udp"
				}
				want[id] = []storedCheck{check}
			}
			if findings := len(lab.submissions(scribe.SourceName)); (findings > 0) != reached {
				t.Errorf("%d scribe submissions", findings)
			}
			lab.noUDPPortReported()
			expectChecks(t, coverage, want)
		})
	}
}

// Without port facts a TCP check says why, and a UDP check still runs.
func TestScribeCoverageWithoutPortFacts(t *testing.T) {
	failure := errors.New("fixture tool failure")
	for _, tc := range []struct {
		name, portRange string
		tools           *coverageTools
		nmapErr         error
		outcome, reason string
	}{
		{"nmap failed and enumeration is off", fmt.Sprint(coverageTCPPort), nil, failure, "failed", "port_scan_failed"},
		{"nmap and enumeration failed", "", &coverageTools{enumErr: failure}, failure, "failed", "port_scan_failed"},
		{"profile scans no ports", "", nil, nil, "no_endpoint", "ports_not_scanned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newCoverageLab(t, DEFAULT_WORKERS, scribe.Options{}, map[string]scribeFixtureModule{
				"fx-tcp": staticModule(matchTCP, withContact(passAction)), "ntp-control": realUDPModules(t)["ntp-control"],
			})
			lab.tools, lab.nmapErr, lab.nmapHosts = tc.tools, tc.nmapErr, nil
			ntp := startUDPResponder(t, listenLoopbackUDP(t), ntpReadvarReply(false))
			scanTypes := []string{"vulnerability"}
			if tc.tools != nil {
				scanTypes = []string{"enumeration", "vulnerability"}
			}
			_, coverage := lab.run("", Template{
				EnabledScripts: []string{"scribe:fx-tcp", "scribe:ntp-control"},
				ScribePolicyArgs: policyArgs(t, map[string]map[string]any{
					"ntp-control": {"endpoint_ip": coverageHost, "endpoint_port": ntp.port},
				}),
				ScanOptions: TemplateOptions{ScanTypes: scanTypes, PortRange: tc.portRange},
			}, coverageHost)
			if n := len(ntp.received()); n != 1 {
				t.Errorf("%d UDP packets, want 1", n)
			}
			expectChecks(t, coverage, map[string][]storedCheck{
				"fx-tcp":      {{Host: coverageHost, Outcome: tc.outcome, Reason: tc.reason}},
				"ntp-control": {{Host: coverageHost, Port: ntp.port, Protocol: "udp", Outcome: "finding", OperatorSelected: true}},
			})
		})
	}
}

// A stop that lands while a finding is being submitted: the scan does not take
// the finding, so coverage must not claim it.
func TestScribeCoverageCancelledDuringSubmission(t *testing.T) {
	for _, stateMode := range []string{"", "keyed"} {
		t.Run("state mode "+map[string]string{"": "legacy", "keyed": "keyed"}[stateMode], func(t *testing.T) {
			lab := newCoverageLab(t, 1, scribe.Options{}, map[string]scribeFixtureModule{"fx-finding": staticModule(matchTCP, matchAction)})
			const id = "cancelled-submission"
			lab.onSubmit = func(request SourcedHostRequest) {
				if request.Source.Name == scribe.SourceName {
					lab.cancel(id, stateMode)
				}
			}
			lab.start(id, stateMode, Template{
				EnabledScripts: []string{"scribe:fx-finding"},
				ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: fmt.Sprint(coverageTCPPort)},
			}, coverageHost)
			_, coverage := lab.waitFor("the interrupted host", id, stateMode, func(scan store.ScanResult, c *storedCoverage) bool {
				return scan.Status == "cancelled" && c != nil && c.Hosts == 1
			})
			if n := len(lab.submissions(scribe.SourceName)); n != 1 {
				t.Errorf("%d scribe submissions, want the interrupted one", n)
			}
			expectChecks(t, coverage, map[string][]storedCheck{"fx-finding": {
				{Host: coverageHost, Port: coverageTCPPort, Protocol: "tcp", Outcome: "cancelled", Reason: "scan_cancelled"},
			}})
			lab.sm.workerPool.Stop()
			scan, _, _ := lab.stored(id, stateMode)
			if scan.Status != "cancelled" || len(scan.Vulnerabilities) != 0 {
				t.Errorf("status %q, stored findings %+v", scan.Status, scan.Vulnerabilities)
			}
		})
	}
}
