package scribe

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
	// OutcomeNoEndpoint means the host offered nothing the check applies to.
	OutcomeNoEndpoint Outcome = "no_endpoint"
	// OutcomeFailed means the check could not start or stopped with an error.
	OutcomeFailed Outcome = "failed"
	// OutcomeCancelled means the scan was stopped before the check finished.
	OutcomeCancelled Outcome = "cancelled"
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
