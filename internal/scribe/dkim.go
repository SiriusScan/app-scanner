package scribe

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

const (
	maxDKIMTags        = 32
	maxDKIMBase64Bytes = 4096
	maxDKIMKeyDERBytes = 3072
)

func isDKIMSelectorQName(qname string) bool {
	idx := strings.Index(qname, "._domainkey.")
	return idx > 0 && idx+len("._domainkey.") < len(qname)
}

// inspectDKIMKeyRecord parses a DKIM key TXT record per RFC 6376 §3.6.1,
// RFC 8301 §3.2, and RFC 8463, computing the actual RSA public modulus bit
// length via Go's standard library (encoding/base64, crypto/x509, crypto/rsa).
func inspectDKIMKeyRecord(raw []byte) map[string]any {
	malformed := func(code string) map[string]any {
		return map[string]any{
			"state":       "malformed",
			"detail_code": code,
		}
	}
	if !utf8.Valid(raw) {
		return malformed("non_utf8")
	}
	for _, b := range raw {
		if b != '\t' && (b < 0x20 || b > 0x7e) {
			return malformed("invalid_chars")
		}
	}
	text := string(raw)
	if strings.Trim(text, " \t") == "" {
		return malformed("empty_record")
	}

	seen := make(map[string]bool)
	versionExplicit := false
	keyAlg := "rsa"
	hasP := false
	pRaw := ""
	hasS := false
	emailService := false
	testingFlag := false

	order := 0
	pos := 0
	for pos < len(text) {
		semi := strings.IndexByte(text[pos:], ';')
		var rawSeg string
		if semi >= 0 {
			rawSeg = text[pos : pos+semi]
		} else {
			rawSeg = text[pos:]
		}
		seg := strings.Trim(rawSeg, " \t")
		if seg == "" {
			// Only one trailing semicolon followed by optional WSP is valid.
			if semi >= 0 {
				return malformed("empty_tag")
			}
			break
		}
		order++
		if order > maxDKIMTags {
			return malformed("too_many_tags")
		}
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 {
			return malformed("invalid_tag_syntax")
		}
		name := strings.Trim(seg[:eq], " \t")
		val := strings.Trim(seg[eq+1:], " \t")
		if !validDKIMTagName(name) {
			return malformed("invalid_tag_name")
		}
		if seen[name] {
			return malformed("duplicate_tag_" + name)
		}
		seen[name] = true

		switch name {
		case "v":
			if order != 1 {
				return malformed("v_must_be_first")
			}
			if val != "DKIM1" {
				return malformed("invalid_version")
			}
			versionExplicit = true
		case "k":
			lv := strings.ToLower(val)
			if !validDKIMKeyword(lv) {
				return malformed("invalid_k")
			}
			keyAlg = lv
		case "p":
			hasP = true
			pRaw = val
		case "h":
			if !validDKIMColonTokens(val, false) {
				return malformed("invalid_h")
			}
		case "s":
			hasS = true
			ok, matchesEmail := parseDKIMServiceTypes(val)
			if !ok {
				return malformed("invalid_s")
			}
			emailService = matchesEmail
		case "t":
			if val != "" {
				if !validDKIMColonTokens(val, false) {
					return malformed("invalid_t")
				}
				for _, part := range strings.Split(val, ":") {
					if strings.EqualFold(strings.Trim(part, " \t"), "y") {
						testingFlag = true
					}
				}
			}
		}

		if semi < 0 {
			break
		}
		pos += semi + 1
	}

	if !hasP {
		return malformed("missing_p")
	}

	// RFC 6376 §3.6.1 allows FWS (space/tab) inside base64 p= data.
	var b64 strings.Builder
	for i := 0; i < len(pRaw); i++ {
		c := pRaw[i]
		if c == ' ' || c == '\t' {
			continue
		}
		if !isBase64Char(c) {
			return malformed("invalid_base64_char")
		}
		if b64.Len() >= maxDKIMBase64Bytes {
			return malformed("key_data_too_large")
		}
		b64.WriteByte(c)
	}
	pClean := b64.String()

	if pClean == "" {
		if hasS && !emailService {
			return map[string]any{
				"state":            "non_email_service",
				"detail_code":      "service_not_email",
				"key_algorithm":    keyAlg,
				"version_explicit": versionExplicit,
				"testing_flag":     testingFlag,
			}
		}
		return map[string]any{
			"state":            "revoked",
			"detail_code":      "empty_p",
			"key_algorithm":    keyAlg,
			"version_explicit": versionExplicit,
			"testing_flag":     testingFlag,
		}
	}

	keyBytes, err := base64.StdEncoding.DecodeString(pClean)
	if err != nil || len(keyBytes) == 0 || len(keyBytes) > maxDKIMKeyDERBytes {
		return malformed("invalid_base64")
	}

	if hasS && !emailService {
		return map[string]any{
			"state":            "non_email_service",
			"detail_code":      "service_not_email",
			"key_algorithm":    keyAlg,
			"version_explicit": versionExplicit,
			"testing_flag":     testingFlag,
		}
	}

	switch keyAlg {
	case "rsa":
		pubAny, err := x509.ParsePKIXPublicKey(keyBytes)
		if err != nil {
			return malformed("invalid_spki")
		}
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return malformed("key_type_mismatch")
		}
		if rsaPub.N == nil || rsaPub.N.Sign() <= 0 || rsaPub.E < 3 || rsaPub.E%2 == 0 {
			return malformed("invalid_rsa_params")
		}
		bits := rsaPub.N.BitLen()
		if bits <= 0 {
			return malformed("invalid_rsa_params")
		}
		return map[string]any{
			"state":            "valid_rsa",
			"detail_code":      "ok",
			"key_algorithm":    "rsa",
			"key_bits":         int64(bits),
			"version_explicit": versionExplicit,
			"testing_flag":     testingFlag,
		}
	case "ed25519":
		if len(keyBytes) != ed25519.PublicKeySize {
			return malformed("invalid_ed25519_key")
		}
		return map[string]any{
			"state":            "non_rsa",
			"detail_code":      "non_rsa_ed25519",
			"key_algorithm":    "ed25519",
			"version_explicit": versionExplicit,
			"testing_flag":     testingFlag,
		}
	default:
		return map[string]any{
			"state":            "non_rsa",
			"detail_code":      "non_rsa_key",
			"key_algorithm":    keyAlg,
			"version_explicit": versionExplicit,
			"testing_flag":     testingFlag,
		}
	}
}

func validDKIMTagName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func validDKIMKeyword(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func validDKIMColonTokens(s string, allowStar bool) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ":") {
		tok := strings.Trim(part, " \t")
		if tok == "" {
			return false
		}
		if allowStar && tok == "*" {
			continue
		}
		if !validDKIMKeyword(tok) {
			return false
		}
	}
	return true
}

func parseDKIMServiceTypes(s string) (bool, bool) {
	if !validDKIMColonTokens(s, true) {
		return false, false
	}
	email := false
	for _, part := range strings.Split(s, ":") {
		tok := strings.ToLower(strings.Trim(part, " \t"))
		if tok == "*" || tok == "email" {
			email = true
		}
	}
	return true, email
}

func isBase64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '='
}
