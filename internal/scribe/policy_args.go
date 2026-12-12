package scribe

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// ProfilePolicyArgs is saved profile configuration, keyed by bare Scribe module ID.
type ProfilePolicyArgs map[string]map[string]json.RawMessage

// PolicyArgRule is an opt-in declaration from the module catalog. Keep settings
// narrowly typed so saved profiles cannot supply observations or target facts.
type PolicyArgRule struct {
	Type   string   `json:"type"`
	Values []string `json:"values,omitempty"`
	Min    *int64   `json:"min,omitempty"`
	Max    *int64   `json:"max,omitempty"`
}

var (
	policyArgName    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	policyIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	policyCookieName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	policyHost       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// ValidatePolicyArgs returns only values declared in this module's catalog schema.
func (m Module) ValidatePolicyArgs(raw map[string]json.RawMessage) (map[string]any, error) {
	if len(raw) > 16 {
		return nil, fmt.Errorf("Scribe module %q accepts at most 16 policy arguments", m.ID)
	}
	args := make(map[string]any, len(raw))
	for key, input := range raw {
		rule, allowed := m.PolicyArgs[key]
		if !allowed || !policyArgName.MatchString(key) {
			return nil, fmt.Errorf("Scribe module %q received an undeclared policy argument", m.ID)
		}
		value, ok := rule.decode(input)
		if !ok {
			return nil, fmt.Errorf("Scribe module %q has an invalid value for policy argument %q", m.ID, key)
		}
		args[key] = value
	}
	return args, nil
}

// unknownPolicyArgType is what decode returns for a declared type it has no
// decoder for.
type unknownPolicyArgType struct{}

// AdmitsPolicyArg reports whether admission has a decoder for this declared
// argument's type. It asks decode itself, so the answer follows
// ValidatePolicyArgs exactly. Value constraints, such as integer bounds or
// enum values, are still checked per value at admission.
func (m Module) AdmitsPolicyArg(name string) bool {
	rule, declared := m.PolicyArgs[name]
	if !declared || !policyArgName.MatchString(name) {
		return false
	}
	marker, _ := rule.decode(json.RawMessage("null"))
	_, unknown := marker.(unknownPolicyArgType)
	return !unknown
}

func (r PolicyArgRule) decode(raw json.RawMessage) (any, bool) {
	if len(raw) == 0 || len(raw) > 8192 {
		return nil, false
	}
	switch r.Type {
	case "boolean":
		var value *bool
		if json.Unmarshal(raw, &value) == nil && value != nil {
			return *value, true
		}
	case "integer":
		var value *int64
		if r.Min != nil && r.Max != nil && json.Unmarshal(raw, &value) == nil && value != nil &&
			*value >= *r.Min && *value <= *r.Max && *value >= -2147483648 && *value <= 2147483647 {
			return *value, true
		}
	case "identifier", "cookie-name", "enum", "host", "path", "dns-name", "dnssec-ds":
		var value string
		if json.Unmarshal(raw, &value) == nil && value != "" && len(value) <= 1024 &&
			strings.IndexFunc(value, unicode.IsControl) < 0 && r.validString(value) {
			return value, true
		}
	default:
		return unknownPolicyArgType{}, false
	}
	return nil, false
}

func (r PolicyArgRule) validString(value string) bool {
	switch r.Type {
	case "identifier":
		return policyIdentifier.MatchString(value)
	case "cookie-name":
		return policyCookieName.MatchString(value)
	case "enum":
		return policyIdentifier.MatchString(value) && slices.Contains(r.Values, value)
	case "host":
		return net.ParseIP(value) != nil || (len(value) <= 253 && policyHost.MatchString(value))
	case "path":
		if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") ||
			strings.ContainsAny(value, "?#\\") || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
			return false
		}
		_, err := url.ParseRequestURI(value)
		return err == nil
	case "dns-name":
		return validPolicyDNSName(value)
	case "dnssec-ds":
		return validPolicyDNSSECDS(value)
	}
	return false
}

func validPolicyDNSName(value string) bool {
	if value == "" || len(value) > 253 || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	if net.ParseIP(value) != nil {
		return false
	}
	labels := strings.Split(value, ".")
	for i, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		allDigits := true
		for j := 0; j < len(label); j++ {
			b := label[j]
			isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
			isDigit := b >= '0' && b <= '9'
			if !isAlpha && !isDigit && b != '-' && b != '_' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
		if i == len(labels)-1 && allDigits {
			return false
		}
	}
	return true
}

func validPolicyDNSSECDS(value string) bool {
	if value == "" || len(value) > 256 || strings.TrimSpace(value) != value {
		return false
	}
	parts := strings.Split(value, " ")
	if len(parts) != 4 {
		return false
	}
	if !validCanonicalDecimalUint(parts[0], 0, 65535) {
		return false
	}
	if !validCanonicalDecimalUint(parts[1], 1, 254) {
		return false
	}
	var wantHexLen int
	switch parts[2] {
	case "2":
		wantHexLen = 64
	case "4":
		wantHexLen = 96
	default:
		return false
	}
	if len(parts[3]) != wantHexLen {
		return false
	}
	_, err := hex.DecodeString(parts[3])
	return err == nil
}

func validCanonicalDecimalUint(s string, minVal, maxVal uint64) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return err == nil && v >= minVal && v <= maxVal
}
