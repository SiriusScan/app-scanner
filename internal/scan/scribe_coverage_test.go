package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius/store"
)

func scribeCoverageRaw(t testing.TB, subScan store.SubScan) json.RawMessage {
	t.Helper()
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(subScan.Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	return metadata[scribeCoverageMetadataKey]
}

// scribeCoverageFixture decodes the record and checks what must always hold.
func scribeCoverageFixture(t testing.TB, subScan store.SubScan) scribeCoverage {
	t.Helper()
	raw := scribeCoverageRaw(t, subScan)
	record, valid := decodeScribeCoverage(raw)
	if !valid || len(raw) > maxScribeCoverageBytes {
		t.Fatalf("invalid record of %d bytes: %.500s", len(raw), raw)
	}
	return record
}

func scribeCoverageIDs(count int, format string) []string {
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf(format, i)
	}
	return ids
}

func TestScribeCoverageRecordsEveryCheck(t *testing.T) {
	const others = `"inventory_reports":{"version":1,"attempted":2},"unrelated":{"keep":[1,2]}`
	subScan := store.SubScan{Type: "network", Enabled: true, Status: "running",
		Progress: store.SubScanProgress{Completed: 1, Total: 3}, Metadata: json.RawMessage(`{` + others + `}`)}
	before := subScan
	startScribeCoverage(&subScan, []string{"b-check", "a-check", "idle"}, []string{"retired"})
	recordScribeCoverage(&subScan, "10.0.0.10", []scribe.Check{
		{ModuleID: "a-check", Digest: "b6f15b3c22f7", Outcome: scribe.OutcomeNotMatched, Port: 80, Protocol: "tcp"},
		{ModuleID: "b-check", Outcome: scribe.OutcomeNoEndpoint, Reason: "no_open_ports"},
	})
	recordScribeCoverage(&subScan, "10.0.0.9", []scribe.Check{
		{ModuleID: "a-check", Outcome: scribe.OutcomeNotMatched, Port: 443, Protocol: "tcp"},
		{ModuleID: "a-check", Outcome: scribe.OutcomeNotMatched, Port: 80, Protocol: "tcp"},
		{ModuleID: "b-check", Outcome: scribe.OutcomeInconclusive, Reason: "no_reply", Port: 123, Protocol: "udp", OperatorSelected: true},
	})

	want := `{"version":1,"selected":4,"hosts":2,"totals":{"inconclusive":1,"no_endpoint":1,"not_matched":3},"modules":[` +
		`{"id":"b-check","counts":{"inconclusive":1,"no_endpoint":1},"reasons":[{"outcome":"inconclusive","code":"no_reply","count":1},{"outcome":"no_endpoint","code":"no_open_ports","count":1}],` +
		`"checks":[{"host":"10.0.0.9","port":123,"protocol":"udp","outcome":"inconclusive","reason":"no_reply","operator_selected":true},{"host":"10.0.0.10","outcome":"no_endpoint","reason":"no_open_ports"}]},` +
		`{"id":"a-check","digest":"b6f15b3c22f7","counts":{"not_matched":3},"checks":[{"host":"10.0.0.9","port":80,"protocol":"tcp","outcome":"not_matched"},{"host":"10.0.0.9","port":443,"protocol":"tcp","outcome":"not_matched"},{"host":"10.0.0.10","port":80,"protocol":"tcp","outcome":"not_matched"}]},` +
		`{"id":"idle","counts":{}}],"unavailable":["retired"]}`
	if got := string(scribeCoverageRaw(t, subScan)); got != want {
		t.Fatalf("record:\n%s\nwant:\n%s", got, want)
	}
	scribeCoverageFixture(t, subScan)
	if !strings.HasPrefix(string(subScan.Metadata), `{"inventory_reports":{"version":1,"attempted":2},`) ||
		!strings.HasSuffix(string(subScan.Metadata), `,"unrelated":{"keep":[1,2]}}`) {
		t.Fatalf("other metadata changed: %s", subScan.Metadata)
	}
	before.Metadata, subScan.Metadata = nil, nil
	if !reflect.DeepEqual(before, subScan) {
		t.Fatalf("coverage changed the sub-scan: %+v", subScan)
	}
}

func TestScribeCoverageRetryAndRestart(t *testing.T) {
	var base store.SubScan
	startScribeCoverage(&base, []string{"one"}, nil)
	started := bytes.Clone(base.Metadata)
	checks := []scribe.Check{{ModuleID: "one", Outcome: scribe.OutcomeFailed, Reason: "timed_out"}}
	recordScribeCoverage(&base, "10.0.0.1", checks)

	first, second := base, base
	recordScribeCoverage(&first, "10.0.0.2", checks)
	recordScribeCoverage(&second, "10.0.0.2", checks)
	if !bytes.Equal(first.Metadata, second.Metadata) || bytes.Equal(first.Metadata, base.Metadata) {
		t.Fatal("re-running the modifier on one base must give one result")
	}
	startScribeCoverage(&first, []string{"one"}, nil)
	if !bytes.Equal(first.Metadata, started) {
		t.Fatalf("restart kept earlier counts: %s", first.Metadata)
	}
	startScribeCoverage(&first, nil, nil)
	if string(first.Metadata) != `{}` {
		t.Fatalf("stale record kept: %s", first.Metadata)
	}
}

func TestScribeCoverageLeavesForeignMetadataAlone(t *testing.T) {
	record := func(body string) string { return `{"scribe_coverage":` + body + `}` }
	module := func(body string) string {
		return record(`{"version":1,"selected":1,"hosts":1,"totals":{"failed":2},"checks_omitted":2,"modules":[{"id":"one",` + body + `}]}`)
	}
	for name, metadata := range map[string]string{
		"old scan":           ``,
		"old scan with keys": `{"inventory_reports":{"version":1}}`,
		"array":              `[1]`,
		"text":               `"x"`,
		"null record":        record(`null`),
		"newer version":      record(`{"version":2,"selected":1,"hosts":0,"totals":{}}`),
		"no totals":          record(`{"version":1,"selected":1,"hosts":0}`),
		"unknown outcome":    record(`{"version":1,"selected":1,"hosts":1,"totals":{"passed":1},"modules_omitted":1,"checks_omitted":1}`),
		"lost checks":        record(`{"version":1,"selected":1,"hosts":1,"totals":{"failed":2},"modules_omitted":1}`),
		"lost module":        record(`{"version":1,"selected":1,"hosts":1,"totals":{"failed":2},"checks_omitted":2}`),
		"module above total": module(`"counts":{"failed":3}`),
		"reasons short":      module(`"counts":{"failed":2},"reasons":[{"outcome":"failed","code":"timed_out","count":1}]`),
		"negative count":     module(`"counts":{"failed":-2}`),
	} {
		t.Run(name, func(t *testing.T) {
			subScan := store.SubScan{Metadata: json.RawMessage(metadata)}
			recordScribeCoverage(&subScan, "10.0.0.1", []scribe.Check{{ModuleID: "one", Outcome: scribe.OutcomeNotMatched}})
			if string(subScan.Metadata) != metadata {
				t.Fatalf("metadata changed to %s", subScan.Metadata)
			}
		})
	}
	// Proves the module template above is valid until a case breaks it.
	if _, valid := decodeScribeCoverage(scribeCoverageRaw(t, store.SubScan{Metadata: json.RawMessage(module(`"counts":{"failed":2}`))})); !valid {
		t.Fatal("control record rejected")
	}
	subScan := store.SubScan{Metadata: json.RawMessage(`[1]`)}
	startScribeCoverage(&subScan, []string{"one"}, nil)
	if string(subScan.Metadata) != `[1]` {
		t.Fatalf("start replaced non-object metadata: %s", subScan.Metadata)
	}
}

func TestScribeCoverageRejectsHostileStrings(t *testing.T) {
	const hostile = `EVIL<script>"\n`
	var subScan store.SubScan
	startScribeCoverage(&subScan, []string{"good", hostile}, []string{hostile + "2", "gone"})
	recordScribeCoverage(&subScan, hostile, []scribe.Check{
		{ModuleID: "good", Digest: hostile, Outcome: hostile, Reason: hostile, Port: 70000, Protocol: hostile},
		{ModuleID: "good", Outcome: "", Port: 53, Protocol: hostile},
		{ModuleID: "good", Outcome: scribe.OutcomeFailed, Reason: hostile},
		{ModuleID: "good", Outcome: scribe.OutcomeFailed, Reason: "timed_out\n"},
		{ModuleID: "good", Outcome: scribe.OutcomeNotMatched, Reason: hostile},
		{ModuleID: hostile, Outcome: scribe.OutcomeFinding},
	})
	if strings.Contains(string(subScan.Metadata), "EVIL") {
		t.Fatalf("hostile text stored: %s", subScan.Metadata)
	}
	record := scribeCoverageFixture(t, subScan)
	wantTotals := scribeCoverageCounts{"inconclusive": 2, "failed": 2, "not_matched": 1, "finding": 1}
	wantReasons := []scribeCoverageReasonRow{{"failed", "unspecified", 2}, {"inconclusive", "unrecognised_outcome", 2}}
	if record.Selected != 4 || record.ModulesOmitted != 1 || record.ChecksOmitted != 1 ||
		!reflect.DeepEqual(record.Unavailable, []string{"gone"}) ||
		!reflect.DeepEqual(record.Totals, wantTotals) || !reflect.DeepEqual(record.Modules[0].Reasons, wantReasons) {
		t.Fatalf("record: %+v", record)
	}
}

func TestScribeCoverageFoldsReasons(t *testing.T) {
	var subScan store.SubScan
	startScribeCoverage(&subScan, []string{"one"}, nil)
	var checks []scribe.Check
	add := func(outcome scribe.Outcome, reason string, count int) {
		for range count {
			checks = append(checks, scribe.Check{ModuleID: "one", Outcome: outcome, Reason: reason})
		}
	}
	add(scribe.OutcomeFailed, "timed_out", 1)
	for i := range 10 {
		add(scribe.OutcomeInconclusive, fmt.Sprintf("code_%d", i), 10-i)
	}
	recordScribeCoverage(&subScan, "10.0.0.1", checks)
	// code_9 was folded: seeing it again must not list it with a partial count.
	recordScribeCoverage(&subScan, "10.0.0.2", []scribe.Check{{ModuleID: "one", Outcome: scribe.OutcomeInconclusive, Reason: "code_9"}})

	want := []scribeCoverageReasonRow{
		{"failed", "timed_out", 1}, {"inconclusive", "other", 11},
		{"inconclusive", "code_0", 10}, {"inconclusive", "code_1", 9}, {"inconclusive", "code_2", 8},
		{"inconclusive", "code_3", 7}, {"inconclusive", "code_4", 6}, {"inconclusive", "code_5", 5},
	}
	if got := scribeCoverageFixture(t, subScan).Modules[0].Reasons; !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons: %+v", got)
	}
}

// syntheticScribeChecks gives host one finding per 500 hosts, some undecided
// checks and passes for the rest.
func syntheticScribeChecks(host int, modules []string) []scribe.Check {
	checks := make([]scribe.Check, len(modules))
	for i, id := range modules {
		checks[i] = scribe.Check{ModuleID: id, Digest: "0123456789ab", Port: 443, Protocol: "tcp", Outcome: scribe.OutcomeNotMatched}
		switch {
		case i == 0 && host%500 == 499:
			checks[i].Outcome = scribe.OutcomeFinding
		case i%9 == 1:
			checks[i].Outcome, checks[i].Reason = scribe.OutcomeInconclusive, fmt.Sprintf("code_%d", host%12)
		}
	}
	return checks
}

func syntheticScribeHost(host int) string { return fmt.Sprintf("10.1.%d.%d", host/256, host%256) }

func TestScribeCoverageLargeScanStaysBounded(t *testing.T) {
	const hosts = 5000
	modules := scribeCoverageIDs(45, "check-%02d")
	var subScan store.SubScan
	startScribeCoverage(&subScan, modules, nil)
	// The cut and the JSON round trip run once per batch: 5,000 of them take
	// minutes under the race detector. TestScribeCoverageWorstCaseRows runs
	// both for every host.
	for host := 0; host < hosts; {
		metadata, _ := scribeCoverageMetadata(&subScan)
		record := scribeCoverageFixture(t, subScan)
		for range 50 {
			record.merge(syntheticScribeHost(host), syntheticScribeChecks(host, modules))
			host++
		}
		storeScribeCoverage(&subScan, metadata, &record)
	}
	record := scribeCoverageFixture(t, subScan)
	want := scribeCoverageCounts{"finding": 10, "inconclusive": 5 * hosts, "not_matched": 40*hosts - 10}
	if !reflect.DeepEqual(record.Totals, want) || record.Hosts != hosts || len(record.Modules) != 45 || record.ModulesOmitted != 0 {
		t.Fatalf("totals %v, hosts %d, rows %d", record.Totals, record.Hosts, len(record.Modules))
	}
	shown := map[scribe.Outcome]int{}
	for _, module := range record.Modules {
		for _, check := range module.Checks {
			shown[check.Outcome]++
		}
	}
	if shown["finding"] != 10 || shown["inconclusive"] == 0 || shown["not_matched"] != 0 ||
		record.ChecksOmitted != uint64(45*hosts-shown["finding"]-shown["inconclusive"]) {
		t.Fatalf("shown %v, omitted %d", shown, record.ChecksOmitted)
	}
}

func TestScribeCoverageWorstCaseRows(t *testing.T) {
	modules := scribeCoverageIDs(300, strings.Repeat("m", 125)+"%03d")
	var subScan store.SubScan
	startScribeCoverage(&subScan, modules, scribeCoverageIDs(300, strings.Repeat("u", 125)+"%03d"))
	if record := scribeCoverageFixture(t, subScan); record.Selected != 600 || len(record.Modules)+int(record.ModulesOmitted) != 300 || len(record.Unavailable) != 32 {
		t.Fatalf("selected %d, rows %d, omitted %d", record.Selected, len(record.Modules), record.ModulesOmitted)
	}
	outcomes := []scribe.Outcome{"no_endpoint", "failed", "inconclusive", "cancelled", "not_matched"}
	for host := range 60 {
		var checks []scribe.Check
		for i, id := range modules {
			outcome := outcomes[(host+i)%len(outcomes)]
			if i == 100 {
				outcome = scribe.OutcomeFinding
			}
			checks = append(checks, scribe.Check{ModuleID: id, Digest: "0123456789ab", Outcome: outcome,
				Reason: strings.Repeat("r", 60) + fmt.Sprintf("%02d", host)})
		}
		recordScribeCoverage(&subScan, syntheticScribeHost(host), checks)
		record := scribeCoverageFixture(t, subScan)
		if record.Totals.sum() != uint64(300*(host+1)) || len(record.Modules)+int(record.ModulesOmitted) != 300 {
			t.Fatalf("host %d: totals %v, rows %d, omitted %d", host, record.Totals, len(record.Modules), record.ModulesOmitted)
		}
		// A surviving row has counted every host: none was dropped and restarted.
		found := false
		for _, module := range record.Modules {
			found = found || module.ID == modules[100]
			if module.Counts.sum() != uint64(host+1) {
				t.Fatalf("host %d: row %s counts %v", host, module.ID, module.Counts)
			}
		}
		if !found {
			t.Fatalf("host %d: the row with findings was dropped", host)
		}
	}
	if record := scribeCoverageFixture(t, subScan); record.ModulesOmitted <= 300-maxScribeCoverageModules {
		t.Fatal("fixture never reached the row limit")
	}
}

func BenchmarkScribeCoverageMergeAtLimit(b *testing.B) {
	modules := scribeCoverageIDs(45, "check-%02d")
	var full store.SubScan
	startScribeCoverage(&full, modules, nil)
	for host := range 200 {
		recordScribeCoverage(&full, syntheticScribeHost(host), syntheticScribeChecks(host, modules))
	}
	if scribeCoverageFixture(b, full).ChecksOmitted == 0 {
		b.Fatal("record is not at its limit")
	}
	checks := syntheticScribeChecks(499, modules)
	b.ReportAllocs()
	for b.Loop() {
		subScan := full
		recordScribeCoverage(&subScan, "10.1.1.243", checks)
	}
}
