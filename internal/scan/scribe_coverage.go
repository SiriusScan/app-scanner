package scan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net"
	"regexp"
	"slices"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius/store"
)

const (
	scribeCoverageMetadataKey = "scribe_coverage"
	scribeCoverageVersion     = 1

	// The scan object is polled every few seconds, so detail is bounded and
	// only the totals are guaranteed to cover every check.
	maxScribeCoverageBytes       = 32 << 10
	maxScribeCoverageModules     = 128
	maxScribeCoverageReasons     = 8
	maxScribeCoverageUnavailable = 32
	maxScribeCoverageCount       = 1<<53 - 1

	scribeReasonOther        = "other"
	scribeReasonUnspecified  = "unspecified"
	scribeReasonUnrecognised = "unrecognised_outcome"
)

var (
	scribeCoverageModuleID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	scribeCoverageReason   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	scribeCoverageDigest   = regexp.MustCompile(`^[0-9a-f]{12}$`)

	// scribeOutcomes lists every outcome, most valuable detail first.
	scribeOutcomes = []scribe.Outcome{
		scribe.OutcomeFinding, scribe.OutcomeFailed, scribe.OutcomeInconclusive,
		scribe.OutcomeCancelled, scribe.OutcomeNoEndpoint, scribe.OutcomeNotMatched,
	}
)

type scribeCoverageCounts map[scribe.Outcome]uint64

type scribeCoverage struct {
	Version        int                    `json:"version"`
	Selected       int                    `json:"selected"`
	Hosts          int                    `json:"hosts"`
	Totals         scribeCoverageCounts   `json:"totals"`
	Modules        []scribeCoverageModule `json:"modules,omitempty"`
	Unavailable    []string               `json:"unavailable,omitempty"`
	ModulesOmitted uint64                 `json:"modules_omitted,omitempty"`
	ChecksOmitted  uint64                 `json:"checks_omitted,omitempty"`
}

type scribeCoverageModule struct {
	ID      string                    `json:"id"`
	Digest  string                    `json:"digest,omitempty"`
	Counts  scribeCoverageCounts      `json:"counts"`
	Reasons []scribeCoverageReasonRow `json:"reasons,omitempty"`
	Checks  []scribeCoverageCheck     `json:"checks,omitempty"`
}

type scribeCoverageReasonRow struct {
	Outcome scribe.Outcome `json:"outcome"`
	Code    string         `json:"code"`
	Count   uint64         `json:"count"`
}

type scribeCoverageCheck struct {
	Host             string         `json:"host,omitempty"`
	Port             int            `json:"port,omitempty"`
	Protocol         string         `json:"protocol,omitempty"`
	Outcome          scribe.Outcome `json:"outcome"`
	Reason           string         `json:"reason,omitempty"`
	OperatorSelected bool           `json:"operator_selected,omitempty"`
}

// startScribeCoverage resets the record for a new run, at the same moment the
// host counter is reset. Every admitted module gets a row before any host
// finishes, so a stopped scan shows what never ran, and a module missing from
// the rows is known to have been omitted.
func startScribeCoverage(subScan *store.SubScan, selected, unavailable []string) {
	metadata, ok := scribeCoverageMetadata(subScan)
	if !ok {
		return
	}
	if len(selected) == 0 && len(unavailable) == 0 {
		if _, stale := metadata[scribeCoverageMetadataKey]; stale {
			delete(metadata, scribeCoverageMetadataKey)
			storeScribeCoverageMetadata(subScan, metadata)
		}
		return
	}

	record := scribeCoverage{Version: scribeCoverageVersion, Totals: scribeCoverageCounts{}}
	seen := make(map[string]bool, len(selected)+len(unavailable))
	for _, id := range selected {
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(record.Modules) < maxScribeCoverageModules && scribeCoverageModuleID.MatchString(id) {
			record.Modules = append(record.Modules, scribeCoverageModule{ID: id, Counts: scribeCoverageCounts{}})
		} else {
			record.ModulesOmitted++
		}
	}
	for _, id := range unavailable {
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(record.Unavailable) < maxScribeCoverageUnavailable && scribeCoverageModuleID.MatchString(id) {
			record.Unavailable = append(record.Unavailable, id)
		}
	}
	record.Selected = len(seen)
	storeScribeCoverage(subScan, metadata, &record)
}

// recordScribeCoverage merges one host's checks into the latest committed
// record. It runs inside the retryable CAS modifier and adds to whatever that
// attempt read. Without a started record the number of selected checks is
// unknown, so nothing is written.
func recordScribeCoverage(subScan *store.SubScan, hostAddress string, checks []scribe.Check) {
	metadata, ok := scribeCoverageMetadata(subScan)
	if !ok {
		return
	}
	raw, started := metadata[scribeCoverageMetadataKey]
	if !started {
		return
	}
	record, valid := decodeScribeCoverage(raw)
	if !valid || uint64(len(checks)) > maxScribeCoverageCount-record.Totals.sum() {
		return
	}
	record.merge(hostAddress, checks)
	storeScribeCoverage(subScan, metadata, &record)
}

// scribeCoverageMetadata reports false when the metadata is not an object and
// must be left alone. JSON null counts as absent.
func scribeCoverageMetadata(subScan *store.SubScan) (map[string]json.RawMessage, bool) {
	var metadata map[string]json.RawMessage
	if len(subScan.Metadata) != 0 && json.Unmarshal(subScan.Metadata, &metadata) != nil {
		return nil, false
	}
	if metadata == nil {
		metadata = make(map[string]json.RawMessage)
	}
	return metadata, true
}

func storeScribeCoverageMetadata(subScan *store.SubScan, metadata map[string]json.RawMessage) {
	if next, err := json.Marshal(metadata); err == nil {
		subScan.Metadata = next
	}
}

func storeScribeCoverage(subScan *store.SubScan, metadata map[string]json.RawMessage, record *scribeCoverage) {
	record.fit()
	raw, err := json.Marshal(record)
	if err != nil {
		return
	}
	metadata[scribeCoverageMetadataKey] = raw
	storeScribeCoverageMetadata(subScan, metadata)
}

func (record *scribeCoverage) merge(hostAddress string, checks []scribe.Check) {
	host := ""
	if ip := net.ParseIP(hostAddress); ip != nil {
		host = ip.String()
	}
	record.Hosts++
	rows := make(map[string]int, len(record.Modules))
	reasonsCut := make([]bool, len(record.Modules))
	for i := range record.Modules {
		rows[record.Modules[i].ID] = i
		reasonsCut[i] = record.Modules[i].reasonsCut()
	}

	for _, check := range checks {
		outcome, reason := scribeCoverageOutcome(check)
		record.Totals[outcome]++
		row, listed := rows[check.ModuleID]
		if !listed {
			// Once a row was omitted its earlier counts are gone. Starting it
			// again would understate them, so an unlisted module stays omitted
			// and is covered by the totals only.
			if record.ModulesOmitted != 0 {
				continue
			}
			if len(record.Modules) == maxScribeCoverageModules || !scribeCoverageModuleID.MatchString(check.ModuleID) {
				record.ModulesOmitted++
				continue
			}
			row = len(record.Modules)
			rows[check.ModuleID] = row
			reasonsCut = append(reasonsCut, false)
			record.Modules = append(record.Modules, scribeCoverageModule{ID: check.ModuleID, Counts: scribeCoverageCounts{}})
		}

		module := &record.Modules[row]
		module.Counts[outcome]++
		if module.Digest == "" && scribeCoverageDigest.MatchString(check.Digest) {
			module.Digest = check.Digest
		}
		if reason != "" && !reasonsCut[row] {
			module.addReason(outcome, reason)
		}
		detail := scribeCoverageCheck{Host: host, Outcome: outcome, Reason: reason, OperatorSelected: check.OperatorSelected}
		if check.Port > 0 && check.Port <= 65535 {
			detail.Port = check.Port
			if check.Protocol == "tcp" || check.Protocol == "udp" {
				detail.Protocol = check.Protocol
			}
		}
		module.Checks = append(module.Checks, detail)
	}
	for i := range record.Modules {
		record.Modules[i].foldReasons()
	}
}

// scribeCoverageOutcome re-checks the runner's values before they reach the
// scan object. Anything unknown is undecided, never a pass.
func scribeCoverageOutcome(check scribe.Check) (scribe.Outcome, string) {
	switch {
	case !slices.Contains(scribeOutcomes, check.Outcome):
		return scribe.OutcomeInconclusive, scribeReasonUnrecognised
	case !scribeOutcomeHasReason(check.Outcome):
		return check.Outcome, ""
	case !scribeCoverageReason.MatchString(check.Reason):
		return check.Outcome, scribeReasonUnspecified
	}
	return check.Outcome, check.Reason
}

func scribeOutcomeHasReason(outcome scribe.Outcome) bool {
	return outcome != scribe.OutcomeFinding && outcome != scribe.OutcomeNotMatched
}

func (counts scribeCoverageCounts) sum() uint64 {
	var total uint64
	for _, count := range counts {
		total += count
	}
	return total
}

// reasonsCut reports that the size limit removed this row's reasons. They stay
// away from then on, because a restarted rollup would not sum to the counts.
func (module *scribeCoverageModule) reasonsCut() bool {
	return len(module.Reasons) == 0 &&
		module.Counts.sum() != module.Counts[scribe.OutcomeFinding]+module.Counts[scribe.OutcomeNotMatched]
}

// addReason sends an unlisted code to an existing "other" row of its outcome:
// it may have been folded there before, and a listed count must be exact.
func (module *scribeCoverageModule) addReason(outcome scribe.Outcome, code string) {
	other := -1
	for i := range module.Reasons {
		row := &module.Reasons[i]
		if row.Outcome != outcome {
			continue
		}
		if row.Code == code {
			row.Count++
			return
		}
		if row.Code == scribeReasonOther {
			other = i
		}
	}
	if other >= 0 {
		module.Reasons[other].Count++
		return
	}
	module.Reasons = append(module.Reasons, scribeCoverageReasonRow{Outcome: outcome, Code: code, Count: 1})
}

// foldReasons keeps the largest rows of the outcome with the most codes and
// folds its rarest into "other", so no outcome loses its only code.
func (module *scribeCoverageModule) foldReasons() {
	// Rarest last within an outcome, "other" never a candidate.
	slices.SortFunc(module.Reasons, func(a, b scribeCoverageReasonRow) int {
		return cmp.Or(
			cmp.Compare(scribeOutcomeRank(a.Outcome), scribeOutcomeRank(b.Outcome)),
			-compareBool(a.Code == scribeReasonOther, b.Code == scribeReasonOther),
			cmp.Compare(b.Count, a.Count),
			cmp.Compare(a.Code, b.Code),
		)
	})
	for len(module.Reasons) > maxScribeCoverageReasons {
		most, last, start := 0, 0, 0
		for i := range module.Reasons {
			if module.Reasons[i].Outcome != module.Reasons[start].Outcome {
				start = i
			}
			if i-start+1 >= most {
				most, last = i-start+1, i
			}
		}
		first := last - most + 1
		rarest := module.Reasons[last]
		module.Reasons = slices.Delete(module.Reasons, last, last+1)
		if module.Reasons[first].Code == scribeReasonOther {
			module.Reasons[first].Count += rarest.Count
		} else {
			rarest.Code = scribeReasonOther
			module.Reasons = slices.Insert(module.Reasons, first, rarest)
		}
	}
}

func scribeOutcomeRank(outcome scribe.Outcome) int { return slices.Index(scribeOutcomes, outcome) }

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// value ranks a row by its most valuable outcome; a module that has not run
// yet ranks last.
func (module *scribeCoverageModule) value() int {
	for rank, outcome := range scribeOutcomes {
		if module.Counts[outcome] != 0 {
			return rank
		}
	}
	return len(scribeOutcomes)
}

// fit cuts the record to the size limit. Every part is encoded once and sizes
// are summed, so the cost is linear in the record plus one host's checks.
func (record *scribeCoverage) fit() {
	header := *record
	header.Modules = nil
	// Room for the largest omission counters, which are only known afterwards.
	header.ModulesOmitted, header.ChecksOmitted = maxScribeCoverageCount, maxScribeCoverageCount
	size := encodedSize(header) + len(`,"modules":[]`)
	sizes := make([]int, len(record.Modules))
	for i := range record.Modules {
		sizes[i] = record.Modules[i].rowSize()
		size += sizes[i]
	}

	if size > maxScribeCoverageBytes {
		// Least valuable rows first, later rows before earlier ones.
		order := make([]int, len(record.Modules))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int {
			return cmp.Or(cmp.Compare(record.Modules[b].value(), record.Modules[a].value()), cmp.Compare(b, a))
		})
		for _, i := range order {
			if size <= maxScribeCoverageBytes {
				break
			}
			if len(record.Modules[i].Reasons) != 0 {
				record.Modules[i].Reasons = nil
				size -= sizes[i]
				sizes[i] = record.Modules[i].rowSize()
				size += sizes[i]
			}
		}
		dropped := make([]bool, len(record.Modules))
		for _, i := range order {
			if size <= maxScribeCoverageBytes {
				break
			}
			dropped[i] = true
			size -= sizes[i]
			record.ModulesOmitted++
		}
		kept := record.Modules[:0]
		for i, module := range record.Modules {
			if !dropped[i] {
				kept = append(kept, module)
			}
		}
		record.Modules = kept
	}

	shown := record.fitChecks(maxScribeCoverageBytes - size)
	record.ChecksOmitted = record.Totals.sum() - shown
}

// fitChecks keeps the most valuable checks across all modules that fit in room
// and leaves each module's list in that same order.
func (record *scribeCoverage) fitChecks(room int) uint64 {
	type candidate struct {
		scribeCoverageCheck
		module, rank int
		address      net.IP
	}
	var candidates []candidate
	for i := range record.Modules {
		for _, check := range record.Modules[i].Checks {
			candidates = append(candidates, candidate{check, i, scribeOutcomeRank(check.Outcome), net.ParseIP(check.Host)})
		}
		record.Modules[i].Checks = nil
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(
			cmp.Compare(a.rank, b.rank),
			bytes.Compare(a.address, b.address),
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Protocol, b.Protocol),
			cmp.Compare(a.module, b.module),
			cmp.Compare(a.Reason, b.Reason),
			compareBool(a.OperatorSelected, b.OperatorSelected),
		)
	})
	var shown uint64
	for _, check := range candidates {
		module := &record.Modules[check.module]
		cost := encodedSize(check.scribeCoverageCheck) + 1 // separator
		if len(module.Checks) == 0 {
			cost += len(`,"checks":[]`)
		}
		if cost > room {
			break
		}
		room -= cost
		module.Checks = append(module.Checks, check.scribeCoverageCheck)
		shown++
	}
	return shown
}

// rowSize is the encoded size of a row without its checks, plus a separator.
func (module scribeCoverageModule) rowSize() int {
	module.Checks = nil
	return encodedSize(module) + 1
}

func encodedSize(value any) int {
	raw, err := json.Marshal(value)
	if err != nil {
		return maxScribeCoverageBytes + 1
	}
	return len(raw)
}

func decodeScribeCoverage(raw json.RawMessage) (scribeCoverage, bool) {
	var record scribeCoverage
	if json.Unmarshal(raw, &record) != nil || !record.valid() {
		return record, false
	}
	return record, true
}

// valid checks the accounting this package promises to readers. A record that
// breaks it came from elsewhere, and adding to it would hide the damage.
func (record *scribeCoverage) valid() bool {
	if record.Version != scribeCoverageVersion || record.Selected < 1 || record.Hosts < 0 ||
		!record.Totals.valid() || record.ModulesOmitted > maxScribeCoverageCount ||
		len(record.Modules) > maxScribeCoverageModules || len(record.Unavailable) > maxScribeCoverageUnavailable {
		return false
	}
	for _, id := range record.Unavailable {
		if !scribeCoverageModuleID.MatchString(id) {
			return false
		}
	}
	listed := scribeCoverageCounts{}
	seen := make(map[string]bool, len(record.Modules))
	var shown uint64
	for i := range record.Modules {
		module := &record.Modules[i]
		if seen[module.ID] || !module.valid() {
			return false
		}
		seen[module.ID] = true
		shown += uint64(len(module.Checks))
		for outcome, count := range module.Counts {
			listed[outcome] += count
			if listed[outcome] > record.Totals[outcome] {
				return false
			}
		}
	}
	total := record.Totals.sum()
	return (record.ModulesOmitted != 0 || listed.sum() == total) &&
		shown <= total && record.ChecksOmitted == total-shown
}

func (counts scribeCoverageCounts) valid() bool {
	if counts == nil {
		return false
	}
	var total uint64
	for outcome, count := range counts {
		if !slices.Contains(scribeOutcomes, outcome) || count > maxScribeCoverageCount-total {
			return false
		}
		total += count
	}
	return true
}

func (module *scribeCoverageModule) valid() bool {
	if !scribeCoverageModuleID.MatchString(module.ID) || !module.Counts.valid() ||
		(module.Digest != "" && !scribeCoverageDigest.MatchString(module.Digest)) ||
		len(module.Reasons) > maxScribeCoverageReasons {
		return false
	}
	type reasonKey struct {
		outcome scribe.Outcome
		code    string
	}
	seen := make(map[reasonKey]bool, len(module.Reasons))
	reasons, shown := scribeCoverageCounts{}, scribeCoverageCounts{}
	for _, row := range module.Reasons {
		key := reasonKey{row.Outcome, row.Code}
		if seen[key] || row.Count == 0 || !scribeOutcomeHasReason(row.Outcome) || !scribeCoverageReason.MatchString(row.Code) ||
			row.Count > module.Counts[row.Outcome]-reasons[row.Outcome] {
			return false
		}
		seen[key] = true
		reasons[row.Outcome] += row.Count
	}
	for _, outcome := range scribeOutcomes {
		if len(module.Reasons) != 0 && scribeOutcomeHasReason(outcome) && reasons[outcome] != module.Counts[outcome] {
			return false
		}
	}
	for _, check := range module.Checks {
		shown[check.Outcome]++
		if shown[check.Outcome] > module.Counts[check.Outcome] || !check.valid() {
			return false
		}
	}
	return true
}

func (check *scribeCoverageCheck) valid() bool {
	return slices.Contains(scribeOutcomes, check.Outcome) &&
		(check.Host == "" || net.ParseIP(check.Host) != nil) &&
		check.Port >= 0 && check.Port <= 65535 &&
		(check.Protocol == "" || check.Protocol == "tcp" || check.Protocol == "udp") &&
		(check.Reason == "" || scribeCoverageReason.MatchString(check.Reason))
}
