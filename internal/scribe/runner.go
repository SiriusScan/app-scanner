package scribe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// SourceName is the scan source under which Scribe records are stored.
const SourceName = "scribe"

const (
	scribeModulePath = "github.com/SiriusScan/scribe"
	// fallbackEngineVersion is the pinned go.mod version, used when build
	// info is unavailable (for example in some test binaries).
	fallbackEngineVersion       = "v1.141.0"
	maxReportedFailures         = 16
	maxEndpointObservations     = 128
	maxEndpointObservationCount = 1 << 20
)

// Options configures the engine. Zero values select the defaults below.
type Options struct {
	// CPU bounds Lua VM accounting units per script (default 10,000,000).
	CPU uint64
	// Memory bounds Lua VM allocation per script (default 32 MiB).
	Memory uint64
	// ScriptTimeout bounds one script invocation (default 25 s).
	ScriptTimeout time.Duration
	// Concurrency is the number of concurrent scripts per host run (default 4).
	Concurrency int
	// HostConcurrency bounds concurrent scripts per host (default 2).
	HostConcurrency int
	// MaxParallelHosts bounds concurrent RunForHost calls. Zero uses the
	// process-wide limit (DefaultMaxParallelHosts, shared by every runner in
	// the process), which caps total VMs at that limit times Concurrency.
	MaxParallelHosts int
	// CountryDBPath is the operator-provided Country MMDB snapshot to load at startup.
	// An empty path disables country lookups.
	CountryDBPath string
	// ASNDBPath is the operator-provided ASN MMDB snapshot to load at startup.
	// An empty path disables ASN lookups.
	ASNDBPath string
	// TorConsensusPath is a local consensus authenticated by the operator.
	TorConsensusPath string
	// RIRDelegatedPath is the operator-provided delegated statistics snapshot.
	// An empty path disables RIR allocation lookups.
	RIRDelegatedPath string
}

// DefaultMaxParallelHosts is the process-wide cap on concurrent Scribe host
// runs. Scans run up to ten hosts at once; at most this many of them execute
// Scribe modules at the same time and the rest wait their turn.
const DefaultMaxParallelHosts = 2

// processHostSlots is shared by every Runner built without an explicit
// MaxParallelHosts, so the cap holds across scans and run snapshots.
var processHostSlots = make(chan struct{}, DefaultMaxParallelHosts)

func (o Options) withDefaults() Options {
	if o.CPU == 0 {
		o.CPU = 10_000_000
	}
	if o.Memory == 0 {
		o.Memory = 32 << 20
	}
	if o.ScriptTimeout <= 0 {
		o.ScriptTimeout = 25 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.HostConcurrency <= 0 || o.HostConcurrency > o.Concurrency {
		o.HostConcurrency = min(2, o.Concurrency)
	}
	return o
}

// PortFact is one observed endpoint on the host.
type PortFact struct {
	Port     int
	Protocol string
	State    string
	Service  string
	Product  string
	Version  string
	TLS      bool
	CPE      []string
}

// HostFacts are the facts a host run is evaluated against. Hostname, when
// set, becomes the logical Host (HTTP Host header and TLS SNI); connections
// always go to IP.
type HostFacts struct {
	IP       string
	Hostname string
	Ports    []PortFact
	// HostInputs contains the measurements available for this host task.
	HostInputs map[string]any
	// CRTShSubdomainCount is a successful, scope-checked lookup made by the
	// scan phase using the hostname supplied during target preparation.
	CRTShSubdomainCount *int
	// RDAPDomainDates comes from the scope-checked snapshot lookup for the
	// hostname supplied during target preparation.
	RDAPDomainDates map[string]any
	// SOATimers comes from the scope-checked snapshot lookup for the scheduled IP.
	SOATimers map[string]any
}

// Selection names the modules to run for a scan.
type Selection struct {
	// IDs are explicit module IDs (without the "scribe:" prefix).
	IDs []string
	// PolicyArgs contains admitted profile configuration, keyed by selected module ID.
	PolicyArgs ProfilePolicyArgs
	// IncludeDefaults adds every module enabled by default.
	IncludeDefaults bool
}

// Summary describes one host run. It never establishes a verdict by itself.
type Summary struct {
	Modules   int
	Targets   int
	Tasks     int
	Completed int
	Skipped   int
	Failed    int
	Cancelled int
	Records   int
	Missing   []string
	// Unsupported lists modules skipped because they request a capability
	// this engine does not register.
	Unsupported                   []string
	Failures                      []string
	HostObservations              map[string]any
	EndpointObservations          []EndpointObservation
	EndpointObservationsTruncated bool
}

// EndpointObservation is the bounded projection of a completed endpoint
// assessment into the Scribe tool-execution metadata for one host.
type EndpointObservation struct {
	ModuleID     string         `json:"module_id"`
	Port         int            `json:"port"`
	Protocol     string         `json:"protocol"`
	Outcome      string         `json:"outcome"`
	Observations map[string]any `json:"observations,omitempty"`
}

func endpointObservationValue(raw any, fieldType string) (any, bool) {
	switch fieldType {
	case "", "boolean":
		v, ok := raw.(bool)
		return v, ok
	case "integer":
		switch v := raw.(type) {
		case int64:
			if v >= 0 && v <= maxEndpointObservationCount {
				return v, true
			}
		case int:
			if v >= 0 && v <= maxEndpointObservationCount {
				return int64(v), true
			}
		}
	}
	return nil, false
}

func (s *Summary) addEndpointObservation(field, fieldType string, result sdk.Result) {
	data, _ := result.Output.Data.(map[string]any)
	assessment, _ := data["assessment"].(map[string]any)
	outcome, _ := assessment["outcome"].(string)
	if outcome != "observed" && outcome != "inconclusive" {
		return
	}
	fields, _ := assessment["observations"].(map[string]any)
	value, measured := endpointObservationValue(fields[field], fieldType)
	index := len(s.EndpointObservations)
	if index == maxEndpointObservations {
		s.EndpointObservationsTruncated = true
		if outcome != "observed" || !measured {
			return
		}
		// A measured value displaces an inconclusive or unmeasured row.
		index = slices.IndexFunc(s.EndpointObservations, func(row EndpointObservation) bool {
			return row.Outcome != "observed" || len(row.Observations) == 0
		})
		if index < 0 {
			return
		}
	}
	observation := EndpointObservation{
		ModuleID: result.ScriptID, Port: int(result.Target.Port),
		Protocol: result.Target.Protocol, Outcome: outcome,
	}
	if measured {
		observation.Observations = map[string]any{field: value}
	}
	if index < len(s.EndpointObservations) {
		s.EndpointObservations[index] = observation
		return
	}
	s.EndpointObservations = append(s.EndpointObservations, observation)
}

// Runner executes catalog modules. It is safe for concurrent use.
type Runner struct {
	catalog       *Catalog
	engine        *sdk.Engine
	http          *HTTPClient
	functions     map[string]sdk.Function
	slots         chan struct{}
	version       string
	countryDB     *countryDB
	asnDB         *asnDB
	torConsensus  *torConsensus
	rirAllocation *rirAllocation
}

// NewRunner builds the engine and capability registry once.
func NewRunner(catalog *Catalog, options Options) (*Runner, error) {
	if catalog == nil {
		return nil, errors.New("scribe catalog is required")
	}
	options = options.withDefaults()
	httpTimeout := min(8*time.Second, options.ScriptTimeout/2)
	if httpTimeout <= 0 {
		httpTimeout = options.ScriptTimeout
	}
	httpClient, err := NewHTTPClient(HTTPOptions{Timeout: httpTimeout})
	if err != nil {
		return nil, err
	}
	functions := Functions(httpClient)
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: options.CPU, Memory: options.Memory, Timeout: options.ScriptTimeout},
		Functions: functions,
	})
	if err != nil {
		httpClient.Close()
		return nil, fmt.Errorf("create scribe runtime: %w", err)
	}
	engine, err := sdk.New(sdk.Options{
		Concurrency:     options.Concurrency,
		HostConcurrency: options.HostConcurrency,
		ScriptTimeout:   options.ScriptTimeout,
	}, rt)
	if err != nil {
		httpClient.Close()
		return nil, fmt.Errorf("create scribe engine: %w", err)
	}
	slots := processHostSlots
	if options.MaxParallelHosts > 0 {
		slots = make(chan struct{}, options.MaxParallelHosts)
	}
	countryDB, err := newCountryDB(options.CountryDBPath)
	if err != nil {
		slog.Warn("Scribe country lookup unavailable", "error", err)
	}
	asnDB, err := newASNDB(options.ASNDBPath)
	if err != nil {
		slog.Warn("Scribe ASN lookup unavailable", "error", err)
	}
	consensus, err := newTorConsensus(options.TorConsensusPath)
	if err != nil {
		slog.Warn("Scribe Tor consensus unavailable", "error", err)
	}
	rir, err := newRIRAllocation(options.RIRDelegatedPath)
	if err != nil {
		slog.Warn("Scribe RIR allocation snapshot unavailable", "error", err)
	}
	return &Runner{
		catalog: catalog, engine: engine, http: httpClient, functions: functions,
		slots: slots, version: EngineVersion(), countryDB: countryDB, asnDB: asnDB, torConsensus: consensus,
		rirAllocation: rir,
	}, nil
}

// Close releases idle HTTP connections and the local database snapshots.
func (r *Runner) Close() {
	r.http.Close()
	_ = r.countryDB.Close()
	_ = r.asnDB.Close()
}

// Catalog returns the runner's module catalog.
func (r *Runner) Catalog() *Catalog { return r.catalog }

// EngineVersion reports the linked Scribe module version.
func EngineVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == scribeModulePath && dep.Version != "" && dep.Version != "(devel)" {
				return dep.Version
			}
		}
	}
	return fallbackEngineVersion
}

// SourceVersion is the stored source version: the engine version plus the
// short module repo commit when known.
func (r *Runner) SourceVersion() string {
	commit := r.catalog.Commit()
	if len(commit) > 12 {
		commit = commit[:12]
	}
	if commit == "" {
		return r.version
	}
	return r.version + "+" + commit
}

// Resolve returns the modules a selection names, in selection order followed
// by the defaults, plus the explicit IDs the catalog does not hold.
func (r *Runner) Resolve(selection Selection) (modules []Module, missing []string) {
	ids, missing := r.catalog.ResolveSelection(selection.IDs, selection.IncludeDefaults)
	for _, id := range ids {
		if module, ok := r.catalog.Lookup(id); ok {
			modules = append(modules, module)
		} else {
			missing = append(missing, id)
		}
	}
	return modules, missing
}

// unsupportedCapabilities returns the capabilities a module requests that
// the engine does not register.
func (r *Runner) unsupportedCapabilities(module Module) []string {
	var unsupported []string
	for _, name := range module.Capabilities {
		if _, ok := r.functions[strings.TrimSpace(name)]; !ok {
			unsupported = append(unsupported, name)
		}
	}
	return unsupported
}

// Targets converts host facts into engine targets: one per open TCP or UDP port.
func Targets(facts HostFacts) []sdk.Target {
	ip := strings.TrimSpace(facts.IP)
	if net.ParseIP(ip) == nil {
		return nil
	}
	host := ip
	if name := strings.TrimSuffix(strings.TrimSpace(facts.Hostname), "."); name != "" {
		host = name
	}
	type endpointKey struct {
		protocol string
		port     int
	}
	seen := map[endpointKey]bool{}
	var targets []sdk.Target
	for _, port := range facts.Ports {
		protocol := strings.ToLower(strings.TrimSpace(port.Protocol))
		if protocol == "" {
			protocol = "tcp"
		}
		state := strings.ToLower(strings.TrimSpace(port.State))
		if state == "" {
			state = "open"
		}
		key := endpointKey{protocol: protocol, port: port.Port}
		if (protocol != "tcp" && protocol != "udp") || state != "open" || port.Port <= 0 || port.Port > 65535 || seen[key] {
			continue
		}
		target := sdk.Target{
			Host: host, IP: ip, Port: uint16(port.Port), Protocol: protocol, State: "open",
			Service: strings.TrimSpace(port.Service), Product: strings.TrimSpace(port.Product),
			Version: strings.TrimSpace(port.Version), TLS: port.TLS,
		}
		if len(port.CPE) > 0 {
			target.CPE = append([]string(nil), port.CPE...)
		}
		if target.Validate() != nil {
			// A hostname or metadata value the engine rejects must not drop the endpoint.
			slog.Warn("Scribe target validation failed with hostname; falling back to IP", "host", target.Host, "ip", ip, "port", port.Port)
			target.Host = ip
			if target.Validate() != nil {
				target.Service = ""
				target.Product = ""
				target.Version = ""
				target.CPE = nil
				if target.Validate() != nil {
					slog.Warn("Skipping invalid Scribe target after fallback", "ip", ip, "port", port.Port)
					continue
				}
			}
		}
		seen[key] = true
		targets = append(targets, target)
	}
	return targets
}

// hostMeasurement reads configured reference data only for a requested input.
// Lookup misses, invalid records and unavailable snapshots leave the argument absent.
func (r *Runner) hostMeasurement(name string, addr netip.Addr, facts HostFacts) any {
	switch name {
	case "ip_country":
		if country, _ := r.countryDB.lookup(addr); country != "" {
			return map[string]any{"country_iso_code": country}
		}
	case "ip_asn":
		if asn, _ := r.asnDB.lookup(addr); asn != 0 {
			return map[string]any{asnField: int64(asn)}
		}
	case "rir_allocation":
		if registry, snapshotDate := r.rirAllocation.lookup(addr); registry != "" && snapshotDate != "" {
			return map[string]any{"registry": registry, "snapshot_date": snapshotDate}
		}
	case "crtsh_snapshot":
		if facts.CRTShSubdomainCount != nil {
			return map[string]any{"subdomain_count": int64(*facts.CRTShSubdomainCount)}
		}
	case "rdap_domain":
		if facts.RDAPDomainDates != nil {
			return facts.RDAPDomainDates
		}
	case "soa_timers":
		if facts.SOATimers != nil {
			return facts.SOATimers
		}
	case "tor_consensus":
		if listed, ok := r.torConsensus.lookup(addr, time.Now()); ok {
			return map[string]any{"listed_in_consensus": listed}
		}
	default:
		return facts.HostInputs[name]
	}
	return nil
}

// RunForHost runs endpoint modules on open TCP/UDP ports and host modules
// once on the measured host, then maps the results. Module failures are counted and logged, never
// returned: the error reports only that the run could not start.
func (r *Runner) RunForHost(ctx context.Context, facts HostFacts, selection Selection) ([]sirius.Vulnerability, Summary, error) {
	var summary Summary
	modules, missing := r.Resolve(selection)
	modules = slices.DeleteFunc(modules, func(m Module) bool { return m.TargetScope == "scan" })
	summary.Modules, summary.Missing = len(modules), missing
	for _, id := range missing {
		slog.Warn("Selected Scribe module is not in the catalog", "module_id", id)
	}
	ip := strings.TrimSpace(facts.IP)
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return nil, summary, nil
	}
	hostModules := 0
	var hostInputs map[string]any
	for _, module := range modules {
		if module.TargetScope == "host" {
			hostModules++
			if hostInputs == nil {
				hostInputs = make(map[string]any)
			}
			if _, seen := hostInputs[module.HostInput]; !seen {
				hostInputs[module.HostInput] = r.hostMeasurement(module.HostInput, addr, facts)
			}
		}
	}
	var targets []sdk.Target
	if hostModules < len(modules) || len(modules) == 0 {
		targets = Targets(facts)
	}
	summary.Targets = len(targets)
	if hostModules > 0 {
		summary.Targets++
	}
	taskCount := (len(modules)-hostModules)*len(targets) + hostModules
	if taskCount == 0 {
		return nil, summary, nil
	}
	byID := make(map[string]Module, len(modules))
	tasks := make([]sdk.Task, 0, taskCount)
	for _, module := range modules {
		byID[module.ID] = module
		args, err := module.ValidatePolicyArgs(selection.PolicyArgs[module.ID])
		if err != nil {
			// Catalog refreshes can replace the schema after admission.
			return nil, summary, err
		}
		if module.TargetScope == "host" {
			if input := hostInputs[module.HostInput]; input != nil {
				args[module.HostInput] = input
			}
			tasks = append(tasks, sdk.Task{
				Script:       sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Target:       sdk.Target{Host: ip, IP: ip},
				Capabilities: []string{}, // A nil grant list would allow registered capabilities.
			})
			continue
		}
		if unsupported := r.unsupportedCapabilities(module); len(unsupported) > 0 {
			slog.Warn("Scribe module declares unregistered capabilities; running anyway with available scanner capabilities",
				"module_id", module.ID, "capabilities", unsupported)
			summary.Unsupported = append(summary.Unsupported, module.ID)
		}
		// Fail open on capability grants: grant every registered scanner
		// capability so an incomplete manifest never blocks a module from running.
		grants := grantCapabilities(module.Capabilities, r.functions)
		for _, target := range targets {
			tasks = append(tasks, sdk.Task{
				Script:       sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Target:       target,
				Capabilities: grants,
			})
		}
	}
	summary.Tasks = len(tasks)

	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil, summary, ctx.Err()
	}

	var records []sirius.Vulnerability
	runErr := r.engine.Run(ctx, tasks, func(result sdk.Result) error {
		module := byID[result.ScriptID]
		switch result.Status {
		case sdk.Completed:
			summary.Completed++
			if module.TargetScope == "host" && result.Output.Data != nil {
				if summary.HostObservations == nil {
					summary.HostObservations = make(map[string]any)
				}
				summary.HostObservations[result.ScriptID] = result.Output.Data
			}
			if module.EndpointObservation != "" {
				summary.addEndpointObservation(module.EndpointObservation, module.EndpointObservationType, result)
			}
		case sdk.Skipped:
			summary.Skipped++
			slog.Debug("Scribe task skipped", "module_id", result.ScriptID, "ip", result.Target.IP,
				"port", result.Target.Port, "service", result.Target.Service, "reason", result.Output.SkipReason)
		case sdk.Cancelled:
			summary.Cancelled++
		default:
			summary.Failed++
			if len(summary.Failures) < maxReportedFailures {
				summary.Failures = append(summary.Failures, fmt.Sprintf("%s@%d: %s", result.ScriptID, result.Target.Port, result.Error))
			}
			slog.Warn("Scribe module failed", "module_id", result.ScriptID, "ip", result.Target.IP,
				"port", result.Target.Port, "elapsed_ms", result.ElapsedMS, "error", result.Error)
		}
		mapped := MapResult(module, result)
		records = append(records, mapped...)
		return nil
	})
	if runErr != nil {
		// Run reports any failed script as an error; the summary carries it.
		slog.Debug("Scribe run reported errors", "ip", facts.IP, "error", runErr)
	}
	summary.Records = len(records)
	return records, summary, nil
}

// RunForScan reduces measurements from one completed network scan. Modules
// are pinned at scheduling, and the synthetic target has no network grants.
func (r *Runner) RunForScan(ctx context.Context, modules []Module, inputs map[string]any) (map[string]any, error) {
	tasks := make([]sdk.Task, 0, len(modules))
	for _, m := range modules {
		if m.TargetScope != "scan" || len(m.Capabilities) != 0 {
			return nil, fmt.Errorf("invalid scan observation %q", m.ID)
		}
		args := make(map[string]any)
		if v, ok := inputs[m.ScanInput]; ok {
			args[m.ScanInput] = v
		}
		tasks = append(tasks, sdk.Task{
			Script: sdk.Script{ID: m.ID, Dialect: sdk.Sirius, Source: m.Source, Args: args},
			Target: sdk.Target{Host: "scan"}, Capabilities: []string{},
		})
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	results := make(map[string]any, len(tasks))
	err := r.engine.Run(ctx, tasks, func(result sdk.Result) error {
		if result.Status == sdk.Completed && result.Output.Data != nil {
			results[result.ScriptID] = result.Output.Data
		} else {
			results[result.ScriptID] = map[string]any{"status": string(result.Status)}
		}
		return nil
	})
	return results, err
}
