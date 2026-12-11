package scribe

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	maxRDAPDomainBytes    = 1 << 20
	maxRDAPDomainDepth    = 32
	maxRDAPDomainValues   = 16_384
	maxRDAPDomainEvents   = 256
	maxRDAPDomainNameSize = 1024
	maxRDAPDomainDateSize = 256 // Also bounds the date strings accepted by Lua.
)

var (
	errInvalidRDAPDomain  = errors.New("invalid or incomplete saved RDAP domain response")
	rdapDomainIDNA        = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.BidiRule(), idna.VerifyDNSLength(true))
	rdapDomainUnicodeIDNA = idna.New(idna.ValidateForRegistration(), idna.VerifyDNSLength(true))
	rdapDomainDate        = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt]([0-9]{2}:[0-9]{2}:)([0-9]{2})(\.[0-9]+)?([Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// RDAPDomainSnapshot holds the dates from one saved domain object, bound to its configured name.
type RDAPDomainSnapshot struct {
	domain                 string
	registrationDate       string
	registryExpirationDate string
}

// LoadRDAPDomainSnapshot loads a bounded local file at startup. Two empty
// arguments disable the snapshot. Errors omit the file path and response data.
func LoadRDAPDomainSnapshot(path, domain string) (*RDAPDomainSnapshot, error) {
	if path == "" && domain == "" {
		return nil, nil
	}
	domain = normalizeRDAPDomainName(domain)
	if path == "" || domain == "" {
		return nil, errors.New("saved RDAP response requires a file and an exact DNS domain")
	}
	data, err := readLocalSnapshot(path, maxRDAPDomainBytes)
	if err != nil {
		return nil, errors.New("saved RDAP response must be a readable, stable regular file of 1 byte to 1 MiB")
	}
	return parseRDAPDomain(data, domain)
}

// Lookup exposes the available dates only for the exact hostname supplied by
// the caller after binding the snapshot to the original scan subject.
func (s *RDAPDomainSnapshot) Lookup(hostname string) map[string]any {
	if s == nil || s.domain == "" || normalizeRDAPDomainName(hostname) != s.domain {
		return nil
	}
	if s.registrationDate == "" && s.registryExpirationDate == "" {
		return nil
	}
	dates := make(map[string]any, 2)
	if s.registrationDate != "" {
		dates["registration_date"] = s.registrationDate
	}
	if s.registryExpirationDate != "" {
		dates["registry_expiration_date"] = s.registryExpirationDate
	}
	return dates
}

func parseRDAPDomain(data []byte, domain string) (*RDAPDomainSnapshot, error) {
	if !utf8.Valid(data) {
		return nil, errInvalidRDAPDomain
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	remaining := maxRDAPDomainValues
	value, err := readRDAPDomainValue(decoder, 1, &remaining)
	object, ok := value.(map[string]any)
	if err != nil || !ok || object["objectClassName"] != "domain" {
		return nil, errInvalidRDAPDomain
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errInvalidRDAPDomain
	}
	for _, key := range []string{"errorCode", "domainSearchResults", "entitySearchResults", "nameserverSearchResults"} {
		if _, present := object[key]; present {
			return nil, errInvalidRDAPDomain
		}
	}

	var hasName bool
	for _, key := range []string{"ldhName", "unicodeName"} {
		value, present := object[key]
		if !present {
			continue
		}
		name, ok := value.(string)
		if !ok {
			return nil, errors.New("saved RDAP response domain does not match the configured domain")
		}
		var normalized string
		if key == "ldhName" {
			if len(name) != utf8.RuneCountInString(name) {
				return nil, errors.New("saved RDAP response domain does not match the configured domain")
			}
			normalized = normalizeRDAPDomainName(name)
		} else {
			normalized = normalizeRDAPUnicodeName(name)
		}
		if normalized != domain {
			return nil, errors.New("saved RDAP response domain does not match the configured domain")
		}
		hasName = true
	}
	if !hasName {
		return nil, errInvalidRDAPDomain
	}

	snapshot := &RDAPDomainSnapshot{domain: domain}
	value, present := object["events"]
	if !present {
		return snapshot, nil
	}
	events, ok := value.([]any)
	if !ok || len(events) > maxRDAPDomainEvents {
		return nil, errInvalidRDAPDomain
	}
	var registration, expiration rdapDomainEventDate
	for _, value := range events {
		event, _ := value.(map[string]any)
		switch event["eventAction"] {
		case "registration":
			registration.observe(event["eventDate"])
		case "expiration":
			expiration.observe(event["eventDate"])
		}
	}
	snapshot.registrationDate = registration.date
	snapshot.registryExpirationDate = expiration.date
	return snapshot, nil
}

// Decode once with explicit bounds and reject duplicate members, including
// escaped spellings of the same key. The decoder and object tree are local to the load.
func readRDAPDomainValue(decoder *json.Decoder, depth int, remaining *int) (any, error) {
	if depth > maxRDAPDomainDepth || *remaining == 0 {
		return nil, errInvalidRDAPDomain
	}
	*remaining = *remaining - 1
	token, err := decoder.Token()
	if err != nil {
		return nil, errInvalidRDAPDomain
	}
	switch token {
	case json.Delim('{'):
		fields := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, errInvalidRDAPDomain
			}
			if _, exists := fields[name]; exists {
				return nil, errInvalidRDAPDomain
			}
			value, err := readRDAPDomainValue(decoder, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			fields[name] = value
		}
		close, err := decoder.Token()
		if err != nil || close != json.Delim('}') {
			return nil, errInvalidRDAPDomain
		}
		return fields, nil
	case json.Delim('['):
		var values []any
		for decoder.More() {
			value, err := readRDAPDomainValue(decoder, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		close, err := decoder.Token()
		if err != nil || close != json.Delim(']') {
			return nil, errInvalidRDAPDomain
		}
		return values, nil
	default:
		return token, nil
	}
}

func normalizeRDAPDomainName(name string) string {
	return normalizeRDAPDomainWithProfile(name, rdapDomainIDNA, false)
}

func normalizeRDAPUnicodeName(name string) string {
	return normalizeRDAPDomainWithProfile(name, rdapDomainUnicodeIDNA, true)
}

func normalizeRDAPDomainWithProfile(name string, profile *idna.Profile, unicodeField bool) string {
	if len(name) > maxRDAPDomainNameSize || !utf8.ValidString(name) {
		return ""
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || strings.HasSuffix(name, ".") || strings.ContainsAny(name, "\u3002\uff0e\uff61") {
		return ""
	}
	candidate := name
	if unicodeField {
		// Lowercase pure-ASCII LDH labels only; keep non-ASCII U-labels intact
		// so ValidateForRegistration rejects uppercase, NFD, or ignored runes.
		parts := strings.Split(name, ".")
		for i, label := range parts {
			if len(label) == utf8.RuneCountInString(label) {
				parts[i] = strings.ToLower(label)
			}
		}
		candidate = strings.Join(parts, ".")
	}
	ascii, err := profile.ToASCII(candidate)
	if err != nil || ascii == "" || strings.HasSuffix(ascii, ".") {
		return ""
	}
	inputLabels, labels := strings.Split(name, "."), strings.Split(ascii, ".")
	if len(inputLabels) != len(labels) {
		return ""
	}
	for i, label := range inputLabels {
		lower := strings.ToLower(label)
		if strings.HasPrefix(lower, "xn--") && lower != labels[i] {
			return "" // Reject noncanonical A-labels that decode to another spelling.
		}
	}
	// IDNA rejects IPv6 punctuation. A numeric final label also excludes IPv4
	// literals, including zero-padded spellings.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return ""
	}
	return ascii
}

type rdapDomainEventDate struct {
	date    string
	invalid bool
}

func (e *rdapDomainEventDate) observe(value any) {
	if e.invalid {
		return
	}
	raw, _ := value.(string)
	date := normalizeRDAPDomainDate(raw)
	if date == "" || (e.date != "" && e.date != date) {
		e.date = ""
		e.invalid = true
		return
	}
	e.date = date
}

func normalizeRDAPDomainDate(value string) string {
	if len(value) > maxRDAPDomainDateSize {
		return ""
	}
	parts := rdapDomainDate.FindStringSubmatch(value)
	if parts == nil {
		return ""
	}
	// Apply the offset to whole seconds only. Preserve arbitrary fractional
	// precision within the input size limit and remove only redundant zeroes.
	seconds := parts[3]
	leapSecond := seconds == "60"
	if leapSecond {
		seconds = "59"
	}
	instant, err := time.Parse(time.RFC3339, parts[1]+"T"+parts[2]+seconds+strings.ToUpper(parts[5]))
	if err != nil {
		return ""
	}
	utc := instant.UTC()
	if utc.Year() < 0 || utc.Year() > 9999 {
		return ""
	}
	whole := utc.Format("2006-01-02T15:04:05")
	if leapSecond {
		if !strings.HasSuffix(whole, "T23:59:59") || !isRDAPDomainLeapSecond(whole[:10]) {
			return ""
		}
		whole = whole[:17] + "60"
	}
	fraction := strings.TrimRight(parts[4], "0")
	if fraction == "." {
		fraction = ""
	}
	return whole + fraction + "Z"
}

func isRDAPDomainLeapSecond(date string) bool {
	// Historical positive UTC leap seconds published by IERS.
	switch date {
	case "1972-06-30", "1972-12-31", "1973-12-31", "1974-12-31", "1975-12-31",
		"1976-12-31", "1977-12-31", "1978-12-31", "1979-12-31", "1981-06-30",
		"1982-06-30", "1983-06-30", "1985-06-30", "1987-12-31", "1989-12-31",
		"1990-12-31", "1992-06-30", "1993-06-30", "1994-06-30", "1995-12-31",
		"1997-06-30", "1998-12-31", "2005-12-31", "2008-12-31", "2012-06-30",
		"2015-06-30", "2016-12-31":
		return true
	default:
		return false
	}
}
