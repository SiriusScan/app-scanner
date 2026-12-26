package scribe

import (
	"net/http"
	"slices"
	"strings"
)

// undecidedPart describes data in which a module reports a clean outcome
// although a part of its check was not decided.
type undecidedPart struct {
	asked func(args map[string]any) bool // nil when the module always checks the part
	path  string                         // dotted path in the module's data
	is    func(value any) bool
	// unless is a path that is true when the module decided on other grounds.
	unless string
}

// undecidedParts lists such data by module. Each entry makes up for a module
// that should have reported "inconclusive" itself, and can go once it does.
// An entry that no longer matches a module's data has no effect.
//
// Modules also list conditions nobody asked for as unknown. Those are not
// gaps, so an entry for an optional condition names the setting that asks.
var undecidedParts = map[string][]undecidedPart{
	"certificate-chain": {
		{path: unknownConditions, is: oneOf("must-staple")},
		{path: "assessment.observations.distrusted_anchor_status", is: oneOf("path_ambiguous", "issuer_unestablished", "alternate_valid_path")},
		{func(args map[string]any) bool { return args["trust_store_mode"] != "none" }, unknownConditions, oneOf("untrusted"), ""},
		{on("blocked_leaf_spki_sha256"), unknownConditions, oneOf("leaf-distrusted-spki"), ""},
		{on("distrusted_anchor_sha256"), unknownConditions, oneOf("distrusted-anchor"), ""},
		{on("distrusted_spki_sha256"), unknownConditions, oneOf("leaf-distrusted-spki"), ""},
		{on("forbid_ca_leaf"), unknownConditions, oneOf("ca-leaf"), ""},
		{on("forbid_extra_certificates"), unknownConditions, oneOf("extra-chain"), ""},
		{on("known_shared_key_record_id"), unknownConditions, oneOf("known-shared-key"), ""},
		{on("max_validity_days"), unknownConditions, oneOf("validity-duration"), ""},
		{on("renewal_window_days"), unknownConditions, oneOf("soon"), ""},
		{on("require_dns_san"), unknownConditions, oneOf("san-required"), ""},
		{on("require_ordered_chain"), unknownConditions, oneOf("chain-order"), ""},
	},
	"cleartext-services": {{path: "error_byte", is: oneOf(-1)}}, // rexec: closed without a reply
	"debug-protocol-policy": {
		{path: "handshake_echoed", is: oneOf(true)}, // JDWP spoke, then did not give its version
		{path: "accept_stat", is: oneOf(2, 4, 5)},   // WDB: version, argument or system error
		{path: "reason", is: oneOf("wdb_error")},
		{path: "http_status", is: temporaryStatus},
	},
	"directory-policy":    {{path: "result_code", is: oneOf(2, 3, 10, 51, 52, 80)}}, // protocol error, time limit, referral, busy, unavailable, other
	"dtls-negotiation":    {{path: "alert_description", is: oneOf(80)}},             // internal_error
	"email-domain-policy": {{path: "assessment.observations.dane.state", is: oneOf("not_evaluated")}, {on("require_spf"), "assessment.observations.conditions.spf_absent", oneOf("unknown"), ""}},
	"ftp-capabilities":    {{path: "observation.evidence_origin", is: oneOf("user_command_421")}}, // too many connections or shutting down
	"http-auth-policy":    {{path: "assessment.observations.response_status", is: oneOf(http.StatusProxyAuthRequired)}},
	"http-cookie-policy": {
		{path: "assessment.observations.response_status", is: temporaryStatus},
		{on("policy_id"), "assessment.observations.conditions.samesite-none", oneOf("unknown"), ""},
		{on("require_httponly"), "assessment.observations.conditions.httponly", oneOf("unknown"), ""},
		{on("session_cookie_name"), "assessment.observations.conditions.secure", oneOf("unknown"), ""},
	},
	"http-proxy-policy": {{path: "assessment.observations.status", is: temporaryStatus, unless: "assessment.observations.client_hop_encrypted"}},
	"http-response-extras": {
		{path: "checks.internal_ip.response_status", is: temporaryStatus},
		{path: "checks.trace.response_status", is: temporaryStatus},
	},
	"ipsec-negotiation": {{on("disallow_ikev1"), "major_version", oneOf(1), ""}}, // speaks IKEv1 but refused these proposals
	"mqtt-policy":       {{path: "observation.return_code", is: oneOf(1, 2, 3)}}, // version, client id or availability, not access
	"ntp-control":       {{path: "is_error", is: oneOf(false)}},                  // a reply that is no mode 6 answer or refusal
	"ot-clinical-exposure-policy": {
		{path: "exception_code", is: oneOf(4, 5, 6, 10, 11)}, // Modbus: device or gateway trouble
		{path: "more_follows", is: oneOf(true)},
		{path: "response_code", is: oneOf(32)}, // HART: busy
	},
	"service-exposure": {{path: "reply_class", is: oneOf("unrecognized")}}, // mDNS
	"smb-negotiate": {
		{on("check_smb1"), "assessment.observations.conditions.smb1", oneOf("unknown"), ""},
		{on("require_encryption"), "assessment.observations.conditions.smb_encryption_unsupported", oneOf("unknown"), ""},
		{on("require_signing"), "assessment.observations.conditions.signing_optional", oneOf("unknown"), ""},
	},
	"ssh-algorithms":  {{path: "assessment.observations.kex_completed", is: oneOf(false)}}, // host key size not read
	"tls-negotiation": {{path: "assessment.observations.probe_status.tls_modern", is: oneOf("alert", "rejected")}},
}

const unknownConditions = "assessment.observations.unknown_conditions"

// partlyChecked reports a clean outcome that left out a part of the check the
// module always runs or the operator asked for.
func partlyChecked(id string, args map[string]any, seen *observation) bool {
	data, _ := seen.output.Data.(map[string]any)
	if _, bare := data["outcome"]; bare && len(data) == 1 && seen.failedCalls+seen.cutCalls > 0 {
		return true // the module does not mention the reply it did not get
	}
	return slices.ContainsFunc(undecidedParts[id], func(part undecidedPart) bool {
		if part.asked != nil && !part.asked(args) {
			return false
		}
		return part.is(valueAt(data, part.path)) && (part.unless == "" || valueAt(data, part.unless) != true)
	})
}

func valueAt(value any, path string) any {
	for key := range strings.SplitSeq(path, ".") {
		table, _ := value.(map[string]any)
		value = table[key]
	}
	return value
}

// on reports whether a saved setting asks for something.
func on(setting string) func(map[string]any) bool {
	return func(args map[string]any) bool {
		value, set := args[setting]
		return set && value != false
	}
}

// oneOf matches a scalar, or a list that holds one of the values.
func oneOf(values ...any) func(any) bool {
	for i, value := range values {
		if number, ok := value.(int); ok {
			values[i] = int64(number) // the type of a Lua integer
		}
	}
	return func(value any) bool {
		if list, ok := value.([]any); ok {
			return slices.ContainsFunc(list, func(item any) bool { return slices.Contains(values, item) })
		}
		return slices.Contains(values, value)
	}
}

// temporaryStatus matches an HTTP status that says "not now". 501 is a
// lasting answer about the method.
func temporaryStatus(value any) bool {
	status, _ := value.(int64)
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError && status != http.StatusNotImplemented
}
