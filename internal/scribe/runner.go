package scribe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tlscap"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// SourceName is the scan source under which Scribe records are stored.
const SourceName = "scribe"

const (
	scribeModulePath = "github.com/SiriusScan/scribe"
	// fallbackEngineVersion is the pinned go.mod version, used when build
	// info is unavailable (for example in some test binaries).
	fallbackEngineVersion = "v1.143.0"
	maxReportedFailures   = 16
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
	// TLSCertOptions configures the shared tlscap.Client used for the
	// tls.certificate_chain capability (trust roots, store label, clock, and
	// handshake timeout). Zero Timeout inherits the runner's HTTP request budget.
	TLSCertOptions tlscap.Options
	// Now overrides the local UTC response-receipt clock for HTTP capabilities; nil uses time.Now.
	Now func() time.Time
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
	// NoPortsReason says why Ports is empty when that is not because a port
	// scan found none: ReasonPortScanFailed or ReasonPortsNotScanned.
	NoPortsReason string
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
	Unsupported []string
	Failures    []string
	// Checks says what every selected catalog module did on this host: one
	// entry per endpoint it ran against, or one for the host when it ran
	// against none. It is complete on error and cancellation too.
	Checks []Check
}

// Runner executes catalog modules. It is safe for concurrent use.
type Runner struct {
	catalog   *Catalog
	engine    *sdk.Engine
	http      *HTTPClient
	functions map[string]sdk.Function
	slots     chan struct{}
	version   string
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
	httpClient, err := NewHTTPClient(HTTPOptions{Timeout: httpTimeout, Now: options.Now})
	if err != nil {
		return nil, err
	}
	tlsOpts := options.TLSCertOptions
	if tlsOpts.Timeout == 0 {
		tlsOpts.Timeout = httpTimeout
	}
	tlsClient, err := tlscap.New(tlsOpts)
	if err != nil {
		httpClient.Close()
		return nil, fmt.Errorf("create scribe TLS certificate client: %w", err)
	}
	functions := observeCalls(FunctionsWithTLS(httpClient, tlsClient))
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
	}, observedRuntime{rt})
	if err != nil {
		httpClient.Close()
		return nil, fmt.Errorf("create scribe engine: %w", err)
	}
	slots := processHostSlots
	if options.MaxParallelHosts > 0 {
		slots = make(chan struct{}, options.MaxParallelHosts)
	}
	return &Runner{
		catalog: catalog, engine: engine, http: httpClient, functions: functions,
		slots: slots, version: EngineVersion(),
	}, nil
}

// Close releases idle HTTP connections. Runs started afterwards fail their
// HTTP calls but never panic.
func (r *Runner) Close() { r.http.Close() }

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

// RunForHost runs the selected modules against every open endpoint of a host,
// plus the UDP endpoint a module's saved settings name for this host, and maps
// the results. Module failures are counted and logged, never returned: the
// error reports only that the run could not start.
func (r *Runner) RunForHost(ctx context.Context, facts HostFacts, selection Selection) (records []sirius.Vulnerability, summary Summary, err error) {
	facts.IP = strings.TrimSpace(facts.IP)
	modules, missing := r.Resolve(selection)
	summary.Modules, summary.Missing = len(modules), missing
	for _, id := range missing {
		slog.Warn("Selected Scribe module is not in the catalog", "module_id", id)
	}
	observed := Targets(facts)
	summary.Targets = len(observed)

	coverage := make([]*moduleCoverage, 0, len(modules))
	byID := make(map[string]*moduleCoverage, len(modules))
	operatorSelected := map[string]bool{}
	tasks := make([]sdk.Task, 0, len(modules)*len(observed))
	for _, module := range modules {
		args, argsErr := module.ValidatePolicyArgs(selection.PolicyArgs[module.ID])
		if argsErr != nil {
			// Catalog refreshes can replace the schema after admission. Only
			// this module is affected; the others still run.
			slog.Warn("Scribe module settings no longer match its catalog entry; not running it", "module_id", module.ID, "error", argsErr)
			summary.Failed++
			rejected := &moduleCoverage{module: module, host: OutcomeFailed, reason: ReasonSettingsRejected}
			coverage, byID[module.ID] = append(coverage, rejected), rejected
			continue
		}
		targets := observed
		if target, ok := operatorUDPTarget(module, args, facts, observed); ok {
			targets = append(slices.Clone(observed), target)
			operatorSelected[module.ID] = true
			summary.Targets++
		}
		entry := newModuleCoverage(module, facts, args, observed, targets)
		coverage, byID[module.ID] = append(coverage, entry), entry
		if len(targets) == 0 {
			continue
		}
		if unsupported := r.unsupportedCapabilities(module); len(unsupported) > 0 {
			slog.Warn("Scribe module declares unregistered capabilities; running anyway with available scanner capabilities",
				"module_id", module.ID, "capabilities", unsupported)
			summary.Unsupported = append(summary.Unsupported, module.ID)
		}
		// The allow-list is never nil: nil would grant every registered name.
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
	defer func() {
		for _, entry := range coverage {
			summary.Checks = append(summary.Checks, entry.checks(ctx.Err() != nil)...)
		}
		summary.Checks = append(summary.Checks, HostChecks(missing, OutcomeFailed, ReasonModuleMissing)...)
	}()
	if len(tasks) == 0 {
		return nil, summary, nil
	}

	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil, summary, ctx.Err()
	}

	seen := &observations{by: make(map[endpointKey]*observation, len(tasks))}
	runErr := r.engine.Run(context.WithValue(ctx, observationsKey{}, seen), tasks, func(result sdk.Result) error {
		switch result.Status {
		case sdk.Completed:
			summary.Completed++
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
		entry := byID[result.ScriptID]
		mapped := MapResult(entry.module, result)
		records = append(records, mapped...)
		entry.add(result, seen.get(result.ScriptID, result.Target), len(mapped),
			operatorSelected[result.ScriptID] && result.Target.Protocol == "udp" && result.Target.State == "open|filtered")
		return nil
	})
	if runErr != nil {
		// Run reports any failed script as an error; the summary carries it.
		slog.Debug("Scribe run reported errors", "ip", facts.IP, "error", runErr)
	}
	summary.Records = len(records)
	return records, summary, nil
}
