package scribe

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	maxCRTShSnapshotBytes = 16 << 20
	maxCRTShIdentities    = 100_000 // Also bounds the count accepted by Lua.
)

// CRTShSnapshot holds a count from one saved response, bound to its query domain.
type CRTShSnapshot struct {
	domain string
	count  int
}

// LoadCRTShSnapshot loads a local startup snapshot for the configured query
// domain. Two empty arguments disable it. Errors omit the path and report data.
func LoadCRTShSnapshot(path, queryDomain string) (*CRTShSnapshot, error) {
	if path == "" && queryDomain == "" {
		return nil, nil
	}
	domain := normalizeCRTShHostname(queryDomain)
	if path == "" || domain == "" {
		return nil, errors.New("saved crt.sh response requires a file and an exact DNS query domain")
	}
	data, err := readLocalSnapshot(path, maxCRTShSnapshotBytes)
	if err != nil {
		return nil, errors.New("saved crt.sh response must be a readable, stable regular file of 1 byte to 16 MiB")
	}
	count, err := countCRTShSubdomains(data, domain)
	if err != nil {
		return nil, err
	}
	return &CRTShSnapshot{domain: domain, count: count}, nil
}

// Lookup returns the saved count, including zero, only for the exact query
// domain. The caller supplies the hostname of the scoped resource owner.
func (s *CRTShSnapshot) Lookup(hostname string) (count int, ok bool) {
	if s == nil || s.domain == "" || normalizeCRTShHostname(hostname) != s.domain {
		return 0, false
	}
	return s.count, true
}

func countCRTShSubdomains(data []byte, domain string) (int, error) {
	invalid := errors.New("invalid or incomplete saved crt.sh response")
	if !utf8.Valid(data) {
		return 0, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return 0, invalid
	}

	subdomains := make(map[string]struct{})
	suffix := "." + domain
	identities := 0
	for decoder.More() {
		names, ok := readCRTShNameValue(decoder)
		if !ok {
			return 0, invalid
		}
		for line := range strings.SplitSeq(names, "\n") {
			identities++
			if identities > maxCRTShIdentities {
				return 0, errors.New("saved crt.sh response exceeds the identity limit")
			}
			identity := strings.TrimPrefix(strings.TrimSuffix(line, "\r"), "*.")
			name := normalizeCRTShHostname(identity)
			if strings.HasSuffix(name, suffix) {
				subdomains[name] = struct{}{}
			}
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return 0, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, invalid
	}
	return len(subdomains), nil
}

func readCRTShNameValue(decoder *json.Decoder) (string, bool) {
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", false
	}
	var names string
	found := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return "", false
		}
		if key != "name_value" {
			var metadata json.RawMessage
			if decoder.Decode(&metadata) != nil {
				return "", false
			}
			continue
		}
		if found {
			return "", false
		}
		value, err := decoder.Token()
		names, found = value.(string)
		if err != nil || !found {
			return "", false
		}
	}
	token, err := decoder.Token()
	return names, found && err == nil && token == json.Delim('}')
}

func normalizeCRTShHostname(name string) string {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 || !strings.Contains(name, ".") {
		return ""
	}
	var hasLetterOrHyphen bool
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		hasLetterOrHyphen = false
		for i := 0; i < len(label); i++ {
			switch b := label[i]; {
			case b >= '0' && b <= '9':
			case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '-':
				hasLetterOrHyphen = true
			default:
				return ""
			}
		}
	}
	// A purely numeric final label would also admit IPv4 literals.
	if !hasLetterOrHyphen {
		return ""
	}
	return strings.ToLower(name)
}
