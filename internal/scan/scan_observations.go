package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius/store"
)

const (
	scanObservationsKey    = "scribe_observations"
	scanObservationsRunKey = "scribe_observations_run"
	maxScanMeasuredHosts   = 256
	maxScanPortIndexBytes  = 64 * 1024
)

// scanObservations belongs to one scheduled execution and is shared by all
// its host snapshots. Only anonymous ordinals leave the collector.
type scanObservations struct {
	runID       string
	modules     []scribe.Module
	inputNames  []string // Measurements requested from each Nmap invocation.
	savedReport *scribe.XMLAddressCounts
	hostIDs     []string
	ordinals    map[string]int

	mu        sync.Mutex
	completed []bool
	finished  int
	portIndex map[int]map[string]any
	portBytes int
	macGroups map[int]string
	reduced   bool
	result    json.RawMessage
}

func (sm *ScanManager) prepareScanObservations(targets []string) ([]string, *scanObservations) {
	if sm.scribe == nil || sm.scribe.runner == nil || len(sm.scribeSelection) == 0 {
		return targets, nil
	}
	release := sm.moduleState().gate.enterAdmission()
	modules, _ := sm.scribe.runner.Resolve(scribe.Selection{IDs: sm.scribeSelection})
	release()
	o := &scanObservations{}
	for _, module := range modules {
		if module.TargetScope == "scan" {
			o.modules = append(o.modules, module)
			if module.ScanInput == "xml_address_counts" {
				// The report belongs to the operator-configured subject. An
				// empty binding applies only to unscoped scans.
				if sm.subjectID == sm.scribe.savedReportSubject {
					o.savedReport = sm.scribe.savedReport
				}
			} else if !slices.Contains(o.inputNames, module.ScanInput) {
				o.inputNames = append(o.inputNames, module.ScanInput)
			}
		}
	}
	if len(o.modules) == 0 {
		return targets, nil
	}
	o.hostIDs = slices.DeleteFunc(slices.Clone(sm.scribeSelection), func(id string) bool {
		return slices.ContainsFunc(o.modules, func(module scribe.Module) bool { return module.ID == id })
	})

	var token [16]byte
	rand.Read(token[:])
	o.runID = hex.EncodeToString(token[:])
	unique := make([]string, 0, len(targets))
	o.ordinals = make(map[string]int, len(targets))
	for _, ip := range targets {
		key := o.targetKey(ip)
		if _, exists := o.ordinals[key]; !exists {
			unique = append(unique, ip)
			o.ordinals[key] = len(unique)
		}
	}
	o.completed = make([]bool, len(unique)+1)
	if slices.Contains(o.inputNames, "port_index") {
		o.portIndex = make(map[int]map[string]any)
		// Every record is charged one comma, with the first accounted for here.
		o.portBytes = len(`{"expected_hosts":,"hosts":[]}`) + len(strconv.Itoa(len(unique))) - 1
	}
	if slices.Contains(o.inputNames, "mac_groups") {
		o.macGroups = make(map[int]string)
	}
	return unique, o
}

func scanObservationAddr(ip string) netip.Addr {
	addr, _ := netip.ParseAddr(ip)
	return addr.Unmap()
}

func (o *scanObservations) targetKey(ip string) string {
	if len(o.inputNames) == 0 {
		// An external report uses the worklist from normal target preparation.
		// Distinct scheduled spellings must keep distinct completion slots.
		return ip
	}
	return scanObservationAddr(ip).String()
}

// record replaces any previous uncommitted measurement for this host. A
// retry that fails or measures a different address clears those facts.
func (o *scanObservations) record(ctx context.Context, scheduled, measured string, inputs map[string]any) {
	if o == nil || len(o.inputNames) == 0 || ctx.Err() != nil {
		return
	}
	scheduledAddr := scanObservationAddr(scheduled)
	id := o.ordinals[o.targetKey(scheduled)]
	if id == 0 {
		return
	}
	if !scheduledAddr.IsValid() || scheduledAddr != scanObservationAddr(measured) {
		inputs = nil
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.completed[id] {
		return
	}
	// A new measurement attempt after a failed state write invalidates the
	// memoized reduction. Retries of the state write alone reuse it.
	o.reduced = false
	o.result = nil
	if o.portIndex != nil {
		if prior := o.portIndex[id]; prior != nil {
			raw, _ := json.Marshal(prior)
			o.portBytes -= len(raw) + 1
			delete(o.portIndex, id)
		}
		record, oversized := scanPortIndexRecord(id, inputs["port_index"])
		if oversized {
			o.portIndex = nil
		} else if record != nil {
			raw, _ := json.Marshal(record)
			o.portBytes += len(raw) + 1
			if len(o.portIndex) == maxScanMeasuredHosts || o.portBytes > maxScanPortIndexBytes {
				o.portIndex = nil
			} else {
				o.portIndex[id] = record
			}
		}
	}
	if o.macGroups != nil {
		delete(o.macGroups, id)
		mac, _ := inputs["mac_groups"].(string)
		if len(mac) != 17 {
			return
		}
		addr, err := net.ParseMAC(mac)
		if err == nil && mac == addr.String() {
			if len(o.macGroups) == maxScanMeasuredHosts {
				o.macGroups = nil
			} else {
				o.macGroups[id] = strings.Clone(mac)
			}
		}
	}
}

func scanPortIndexRecord(id int, input any) (map[string]any, bool) {
	portIndex, _ := input.(map[string]any)
	if portIndex["input_limit"] == true {
		return nil, true
	}
	complete, valid := portIndex["complete"].(bool)
	rows, haveRows := portIndex["rows"].([]any)
	if !valid || !haveRows || len(rows) > 2 {
		return nil, false
	}
	copied := make([]any, 0, len(rows))
	bytes := 0
	for _, row := range rows {
		fields, _ := row.(map[string]any)
		protocol, _ := fields["protocol"].(string)
		ports, _ := fields["ports"].(string)
		if protocol != "tcp" && protocol != "udp" || ports == "" {
			return nil, false
		}
		bytes += len(ports)
		if bytes > maxScanPortIndexBytes {
			return nil, true
		}
		if strings.ContainsFunc(ports, func(c rune) bool {
			return (c < '0' || c > '9') && c != ',' && c != '-'
		}) {
			return nil, false
		}
		copied = append(copied, map[string]any{"protocol": protocol, "ports": strings.Clone(ports)})
	}
	return map[string]any{"id": id, "complete": complete, "rows": copied}, false
}

// inputs is called with mu held, after all scheduled host attempts finished.
func (o *scanObservations) inputs() map[string]any {
	inputs := make(map[string]any, len(o.inputNames))
	if o.savedReport != nil {
		inputs["xml_address_counts"] = map[string]any{"ipv4": o.savedReport.IPv4, "ipv6": o.savedReport.IPv6}
	}
	envelope := func(hosts []any) map[string]any {
		return map[string]any{"expected_hosts": len(o.ordinals), "hosts": hosts}
	}
	if o.portIndex != nil {
		hosts := make([]any, 0, len(o.portIndex))
		for _, id := range slices.Sorted(maps.Keys(o.portIndex)) {
			hosts = append(hosts, o.portIndex[id])
		}
		inputs["port_index"] = envelope(hosts)
	}
	if o.macGroups != nil {
		hosts := make([]any, 0, len(o.macGroups))
		groups := make(map[string]int)
		for _, id := range slices.Sorted(maps.Keys(o.macGroups)) {
			mac := o.macGroups[id]
			group := groups[mac]
			if group == 0 {
				group = len(groups) + 1
				groups[mac] = group
			}
			hosts = append(hosts, map[string]any{"id": id, "group": group})
		}
		inputs["mac_groups"] = envelope(hosts)
	}
	for _, name := range o.inputNames {
		if _, exists := inputs[name]; !exists {
			inputs[name] = map[string]any{"input_limit": true}
		}
	}
	return inputs
}

func (o *scanObservations) reduce(ctx context.Context, runner *scribe.Runner, scanID string) {
	if o.reduced {
		return
	}
	o.reduced = true
	result, err := runner.RunForScan(ctx, o.modules, o.inputs())
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		// The SDK can return an error for one module and valid results for others.
		slog.Warn("Scribe scan observation failed", "scan_id", scanID, "error", err)
	}
	if len(result) > 0 {
		o.result, err = json.Marshal(result)
		if err != nil {
			slog.Warn("Cannot encode scan observations", "scan_id", scanID, "error", err)
		}
	}
}

func scanObservationMetadata(subScan store.SubScan) (map[string]json.RawMessage, bool) {
	metadata := make(map[string]json.RawMessage)
	if len(subScan.Metadata) > 0 && json.Unmarshal(subScan.Metadata, &metadata) != nil {
		return nil, false
	}
	if metadata == nil {
		metadata = make(map[string]json.RawMessage)
	}
	return metadata, true
}

func startScanObservations(subScan *store.SubScan, o *scanObservations) bool {
	metadata, ok := scanObservationMetadata(*subScan)
	if !ok || (o == nil && metadata[scanObservationsRunKey] == nil && metadata[scanObservationsKey] == nil) {
		return false
	}
	delete(metadata, scanObservationsKey)
	delete(metadata, scanObservationsRunKey)
	if o != nil {
		metadata[scanObservationsRunKey], _ = json.Marshal(o.runID)
	}
	subScan.Metadata, _ = json.Marshal(metadata)
	return o != nil
}

func scanObservationsMatch(subScan store.SubScan, o *scanObservations) bool {
	metadata, _ := scanObservationMetadata(subScan)
	raw := metadata[scanObservationsRunKey]
	if o == nil {
		return raw == nil
	}
	var runID string
	return json.Unmarshal(raw, &runID) == nil && runID == o.runID
}

func (o *scanObservations) publish(subScan *store.SubScan) {
	metadata, _ := scanObservationMetadata(*subScan)
	delete(metadata, scanObservationsRunKey)
	if len(o.result) != 0 {
		metadata[scanObservationsKey] = o.result
	}
	subScan.Metadata, _ = json.Marshal(metadata)
}
