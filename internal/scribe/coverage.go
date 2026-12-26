package scribe

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"

	sdk "github.com/SiriusScan/scribe"
)

// Outcome is what one selected check established about one endpoint. Only
// OutcomeNotMatched is a pass: a module must say so explicitly.
type Outcome string

const (
	// OutcomeFinding means the check stored at least one finding.
	OutcomeFinding Outcome = "finding"
	// OutcomeNotMatched means the check ran, decided and found nothing.
	OutcomeNotMatched Outcome = "not_matched"
	// OutcomeInconclusive means the check ran but could not decide.
	OutcomeInconclusive Outcome = "inconclusive"
	// OutcomeNoEndpoint means the check contacted nothing on this host: no
	// endpoint applied, or its saved settings did not let it start.
	OutcomeNoEndpoint Outcome = "no_endpoint"
	// OutcomeFailed means the check could not start or stopped with an error.
	OutcomeFailed Outcome = "failed"
	// OutcomeCancelled means the scan was stopped before the check finished.
	OutcomeCancelled Outcome = "cancelled"
)

// Reason codes assigned by the scanner. Modules add their own fixed codes.
const (
	ReasonNoOpenPorts        = "no_open_ports"
	ReasonPortsNotScanned    = "ports_not_scanned"
	ReasonPortScanFailed     = "port_scan_failed"
	ReasonNoMatchingService  = "no_matching_service"
	ReasonPortNotOpen        = "port_not_open"
	ReasonPortNotSet         = "port_not_set"
	ReasonAddressNotSet      = "address_not_set"
	ReasonOtherAddress       = "other_address"
	ReasonPhaseOff           = "vulnerability_phase_off"
	ReasonEngineUnavailable  = "engine_unavailable"
	ReasonModuleMissing      = "module_missing"
	ReasonSettingsRejected   = "settings_rejected"
	ReasonCapabilityMissing  = "capability_missing"
	ReasonTimedOut           = "timed_out"
	ReasonModuleError        = "module_error"
	ReasonScanCancelled      = "scan_cancelled"
	ReasonProbeFailed        = "probe_failed"
	ReasonPartlyChecked      = "partly_checked"
	ReasonObservedOnly       = "observed_only"
	ReasonNoOutcome          = "no_outcome"
	ReasonUnrecognised       = "unrecognised_outcome"
	ReasonUnconfirmedMatch   = "unconfirmed_match"
	ReasonUnspecified        = "unspecified"
	moduleDigestLen          = 12
	monotonicClockCapability = "clock.millis"
)

// Check is the coverage record of one module against one endpoint, or against
// the whole host (Port 0) when it reached no endpoint. It holds typed facts
// and fixed reason codes only: never banners, hostnames or response data.
type Check struct {
	ModuleID string
	// Digest is the first 12 hex digits of the module's SHA-256; empty when
	// the module could not be looked up.
	Digest   string
	Port     int
	Protocol string
	// OperatorSelected marks an endpoint taken from the saved profile. The
	// scan did not observe it as open.
	OperatorSelected bool
	Outcome          Outcome
	// Reason is a lowercase snake_case code; empty only for findings and passes.
	Reason string
}

// HostChecks records the same outcome for every selected module, for a host
// the engine never ran on.
func HostChecks(ids []string, outcome Outcome, reason string) []Check {
	checks := make([]Check, len(ids))
	for i, id := range ids {
		checks[i] = Check{ModuleID: id, Outcome: outcome, Reason: reason}
	}
	return checks
}

// observation is what one script invocation really did. The engine turns some
// explicit clean verdicts into skips and drops their data, and a result does
// not say whether anything was contacted, so both are captured underneath it.
type observation struct {
	output sdk.Output
	err    error
	// calls and failedCalls count capability calls that can reach the target.
	// cutCalls count replies that settle nothing: cut short, or an HTTP 429 or 5xx.
	calls, failedCalls, cutCalls int
}

type (
	observationKey  struct{}
	observationsKey struct{}
	endpointKey     struct {
		module, protocol string
		port             uint16
	}
)

// observations collects one host run's observations by module and endpoint.
type observations struct {
	mu sync.Mutex
	by map[endpointKey]*observation
}

func (o *observations) get(id string, target sdk.Target) *observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.by[endpointKey{id, target.Protocol, target.Port}]
}

type observedRuntime struct{ sdk.Runtime }

func (r observedRuntime) Execute(ctx context.Context, task sdk.Task) (sdk.Output, error) {
	seen := &observation{}
	seen.output, seen.err = r.Runtime.Execute(context.WithValue(ctx, observationKey{}, seen), task)
	if all, ok := ctx.Value(observationsKey{}).(*observations); ok {
		all.mu.Lock()
		all.by[endpointKey{task.Script.ID, task.Target.Protocol, task.Target.Port}] = seen
		all.mu.Unlock()
	}
	return seen.output, seen.err
}

// observeCalls counts each capability call against the running script.
func observeCalls(functions map[string]sdk.Function) map[string]sdk.Function {
	observed := make(map[string]sdk.Function, len(functions))
	for name, function := range functions {
		if name == monotonicClockCapability { // contacts nothing
			observed[name] = function
			continue
		}
		observed[name] = func(ctx context.Context, target sdk.Target, args []any) (any, error) {
			value, err := function(ctx, target, args)
			if seen, ok := ctx.Value(observationKey{}).(*observation); ok {
				seen.calls++
				if err != nil {
					seen.failedCalls++
				} else if settlesNothing(value) {
					seen.cutCalls++
				}
			}
			return value, err
		}
	}
	return observed
}

// settlesNothing reports a reply that arrived but cannot show a condition is
// absent. Only the HTTP capabilities return an integer status.
func settlesNothing(value any) bool {
	reply, _ := value.(map[string]any)
	return reply["truncated"] == true || temporaryStatus(reply["status"])
}

// moduleCoverage gathers one module's results on one host.
type moduleCoverage struct {
	module  Module
	args    map[string]any
	host    Outcome // host-level outcome when no endpoint was reached
	reason  string
	tasks   int
	results int
	ran     []Check
	// unstarted is set when cancellation stopped an endpoint before contact.
	unstarted bool
}

// newModuleCoverage starts from the most specific reason the scan itself can
// give for reaching no endpoint. A module's own reason may replace it.
// targets holds the observed endpoints and any UDP endpoint from the profile.
func newModuleCoverage(module Module, facts HostFacts, args map[string]any, observed, targets []sdk.Target) *moduleCoverage {
	coverage := &moduleCoverage{module: module, args: args, host: OutcomeNoEndpoint, tasks: len(targets)}
	address, _ := args["endpoint_ip"].(string)
	port, hasPort := args["endpoint_port"].(int64)
	tcp, udp := moduleProtocols(module)
	open := func(target sdk.Target) bool { return int64(target.Port) == port }
	if tcp { // the profile naming a UDP endpoint does not make a TCP port open
		targets = observed
	}
	switch {
	case address != "" && address != facts.IP:
		coverage.reason = ReasonOtherAddress
	case udp && !tcp && !hasPort:
		coverage.reason = ReasonPortNotSet
	case udp && !tcp && address == "":
		coverage.reason = ReasonAddressNotSet
	case len(targets) == 0 && facts.NoPortsReason != "":
		coverage.reason = facts.NoPortsReason
		if facts.NoPortsReason == ReasonPortScanFailed {
			coverage.host = OutcomeFailed
		}
	case len(targets) == 0:
		coverage.reason = ReasonNoOpenPorts
	case hasPort && !slices.ContainsFunc(targets, open):
		coverage.reason = ReasonPortNotOpen
	default:
		coverage.reason = ReasonNoMatchingService
	}
	return coverage
}

// add classifies one engine result. stored is the number of findings kept.
func (c *moduleCoverage) add(result sdk.Result, seen *observation, stored int, operatorSelected bool) {
	c.results++
	outcome, reason := classify(c.module, c.args, result, seen, stored)
	switch {
	case outcome == OutcomeCancelled && (seen == nil || seen.calls == 0):
		c.unstarted = true
	case outcome == OutcomeNoEndpoint && operatorSelected && reason != "":
		// Why the endpoint the operator named was declined says more than which ports are open.
		c.host, c.reason = OutcomeNoEndpoint, reason
	case outcome == OutcomeNoEndpoint:
		// Results arrive in any order; the smallest code keeps this stable.
		if reason != "" && (c.reason == ReasonNoMatchingService || !isScannerReason(c.reason) && reason < c.reason) {
			c.reason = reason
		}
	default:
		c.ran = append(c.ran, Check{
			ModuleID: c.module.ID, Digest: shortDigest(c.module),
			Port: int(result.Target.Port), Protocol: result.Target.Protocol,
			OperatorSelected: operatorSelected, Outcome: outcome, Reason: reason,
		})
	}
}

// checks returns one check per endpoint the module ran against, or one for
// the host when it ran against none, so no selected module goes missing.
func (c *moduleCoverage) checks(cancelled bool) []Check {
	host := Check{ModuleID: c.module.ID, Digest: shortDigest(c.module), Outcome: c.host, Reason: c.reason}
	switch {
	case c.unstarted, c.results < c.tasks && cancelled:
		host.Outcome, host.Reason = OutcomeCancelled, ReasonScanCancelled
	case c.results < c.tasks:
		host.Outcome, host.Reason = OutcomeFailed, ReasonEngineUnavailable
	case len(c.ran) > 0:
		return c.sorted()
	}
	return append(c.sorted(), host)
}

func (c *moduleCoverage) sorted() []Check {
	slices.SortFunc(c.ran, func(a, b Check) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol))
	})
	return c.ran
}

// classify decides what one result means. When evidence conflicts it takes
// the more cautious reading: a pass needs an explicit not_matched outcome,
// no undecided part, and at least one capability call that worked.
func classify(module Module, args map[string]any, result sdk.Result, seen *observation, stored int) (Outcome, string) {
	switch result.Status {
	case sdk.Cancelled:
		return OutcomeCancelled, ReasonScanCancelled
	case sdk.Completed, sdk.Skipped:
	default:
		return OutcomeFailed, failureReason(seen)
	}
	if stored > 0 {
		return OutcomeFinding, ""
	}
	if seen == nil || seen.output.Skipped {
		return OutcomeNoEndpoint, ""
	}
	outcome, reason := moduleOutcome(module, seen.output.Data)
	if seen.calls == 0 {
		// Without contact there is no observation. Many modules see every
		// endpoint and decline those their settings do not name.
		if endpointReason(reason) {
			reason = ""
		}
		return OutcomeNoEndpoint, reason
	}
	undecided := func(fallback string) (Outcome, string) {
		return OutcomeInconclusive, cmp.Or(reason, fallback)
	}
	switch outcome {
	case "not_matched":
		if seen.output.Verdict == sdk.Vulnerable {
			return OutcomeInconclusive, ReasonUnconfirmedMatch
		}
		if seen.failedCalls == seen.calls {
			return OutcomeInconclusive, ReasonProbeFailed
		}
		if partlyChecked(module.ID, args, seen) {
			return OutcomeInconclusive, ReasonPartlyChecked
		}
		return OutcomeNotMatched, ""
	case "matched":
		return OutcomeInconclusive, ReasonUnconfirmedMatch
	case "inconclusive", "unavailable", "not_assessed", "skipped":
		return undecided(ReasonUnspecified)
	case "observed":
		return OutcomeInconclusive, ReasonObservedOnly
	case "":
		return undecided(ReasonNoOutcome)
	default:
		return undecided(ReasonUnrecognised)
	}
}

func failureReason(seen *observation) string {
	var denied *sdk.CapabilityDeniedError
	switch {
	case seen == nil:
		return ReasonModuleError
	case errors.As(seen.err, &denied):
		return ReasonCapabilityMissing
	case errors.Is(seen.err, context.DeadlineExceeded):
		return ReasonTimedOut
	default:
		return ReasonModuleError
	}
}

// moduleOutcome reads the two shapes modules use: outcome and reason directly
// in data, or data.assessment.outcome with data.reason.code.
func moduleOutcome(module Module, value any) (outcome, reason string) {
	data, _ := value.(map[string]any)
	if assessment, ok := data["assessment"].(map[string]any); ok {
		outcome, _ = assessment["outcome"].(string)
	} else {
		outcome, _ = data["outcome"].(string)
	}
	code, ok := data["reason"].(string)
	if !ok {
		table, _ := data["reason"].(map[string]any)
		code, _ = table["code"].(string)
	}
	return outcome, fixedReason(module, code)
}

var reasonCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// fixedReason keeps a reason only when it is part of a fixed vocabulary: a
// literal in the module's verified source or a code a capability defines.
// Anything else could carry text the target sent.
func fixedReason(module Module, code string) string {
	if code == "" {
		return ""
	}
	if reasonCodePattern.MatchString(code) &&
		(capabilityReasons[code] || bytes.Contains(module.Source, []byte(`"`+code+`"`)) || bytes.Contains(module.Source, []byte(`'`+code+`'`))) {
		return code
	}
	return ReasonUnspecified
}

// endpointReason reports a module code that only says "not this endpoint".
func endpointReason(code string) bool {
	switch code {
	case "protocol_mismatch", "protocol_missing", "tls_forbidden", "tls_required", "tls_unsupported_for_udp", "identity_mismatch", "identity_missing":
		return true
	}
	return strings.HasPrefix(code, "endpoint_")
}

func isScannerReason(code string) bool {
	switch code {
	case ReasonNoOpenPorts, ReasonPortsNotScanned, ReasonPortScanFailed, ReasonNoMatchingService, ReasonPortNotOpen, ReasonPortNotSet, ReasonAddressNotSet, ReasonOtherAddress:
		return true
	}
	return false
}

func shortDigest(module Module) string {
	return module.SHA256[:min(moduleDigestLen, len(module.SHA256))]
}
