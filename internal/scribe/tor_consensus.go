package scribe

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	maxTorConsensusBytes = 16 << 20
	maxTorConsensusLine  = 16 << 10
	torConsensusTime     = "2006-01-02 15:04:05"
)

type torConsensus struct {
	addresses  map[netip.Addr]struct{}
	validAfter time.Time
	validUntil time.Time
}

// A configured path attests that the operator's Tor client authenticated the
// exact snapshot bytes. Parsing checks the framing and the membership data.
func newTorConsensus(path string) (*torConsensus, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readLocalSnapshot(path, maxTorConsensusBytes)
	if err != nil {
		return nil, err
	}
	return parseTorConsensus(string(data))
}

func (c *torConsensus) lookup(ip netip.Addr, now time.Time) (listed, ok bool) {
	if c == nil || !ip.Is4() || now.Before(c.validAfter) || !now.Before(c.validUntil) {
		return false, false
	}
	_, listed = c.addresses[ip]
	return listed, true
}

// The snapshot reader recognizes the framing in the Tor directory protocol's
// vote and consensus formats, using the footer introduced in consensus method 9.
// Ancillary fields are opaque. Their semantics and signature verification are
// handled by the operator's Tor client.
func parseTorConsensus(data string) (*torConsensus, error) {
	if len(data) > maxTorConsensusBytes {
		return nil, errors.New("Tor consensus snapshot exceeds 16 MiB")
	}
	lines := torConsensusLines{remaining: data}
	line := lines.take()
	if line != "network-status-version 3" && line != "network-status-version 3 ns" {
		return nil, errors.New("expected a raw unflavored Tor v3 network-status document")
	}
	if lines.take() != "vote-status consensus" {
		return nil, errors.New("expected vote-status consensus")
	}

	c := &torConsensus{addresses: make(map[netip.Addr]struct{})}
	var freshUntil time.Time
	preamble := make(map[string]bool)
	for lines.keyword() != "dir-source" {
		item := lines.take()
		key, args := torConsensusItem(item)
		if preamble[key] && key != "package" {
			return nil, lines.invalid("duplicate preamble item")
		}
		preamble[key] = true
		var err error
		switch key {
		case "valid-after":
			c.validAfter, err = parseTorConsensusTime(args)
		case "fresh-until":
			freshUntil, err = parseTorConsensusTime(args)
		case "valid-until":
			c.validUntil, err = parseTorConsensusTime(args)
		case "consensus-method":
			var method uint64
			method, err = strconv.ParseUint(args, 10, 32)
			if err == nil && method < 9 {
				return nil, lines.invalid("consensus method predates the directory footer")
			}
		case "voting-delay":
			fields := strings.Fields(args)
			if len(fields) != 2 || !torDecimal(fields[0], 32, false) || !torDecimal(fields[1], 32, false) {
				return nil, lines.invalid("invalid voting-delay")
			}
		case "known-flags":
			if len(strings.Fields(args)) == 0 {
				return nil, lines.invalid("missing known flags")
			}
		case "client-versions", "server-versions", "package", "params",
			"recommended-client-protocols", "recommended-relay-protocols",
			"required-client-protocols", "required-relay-protocols",
			"shared-rand-previous-value", "shared-rand-current-value":
		default:
			return nil, lines.invalid("unexpected preamble item")
		}
		if err != nil {
			return nil, lines.invalid("invalid preamble value")
		}
	}
	if !preamble["consensus-method"] || !preamble["known-flags"] || !preamble["voting-delay"] ||
		c.validAfter.IsZero() || !c.validAfter.Before(freshUntil) || !freshUntil.Before(c.validUntil) {
		return nil, lines.invalid("incomplete preamble or invalid validity window")
	}

	var hasAuthority bool
	for lines.keyword() == "dir-source" {
		fields := strings.Fields(lines.take())
		if len(fields) != 7 || !torHexDigest(fields[2]) {
			return nil, lines.invalid("invalid directory source")
		}
		if strings.HasSuffix(fields[1], "-legacy") {
			continue
		}
		if lines.keyword() != "contact" {
			return nil, lines.invalid("missing authority contact item")
		}
		lines.take()
		key, digest := torConsensusItem(lines.take())
		if key != "vote-digest" || len(digest) != 40 && len(digest) != 64 {
			return nil, lines.invalid("missing or malformed vote digest")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, lines.invalid("malformed vote digest")
		}
		hasAuthority = true
	}
	if !hasAuthority {
		return nil, lines.invalid("missing authority entry")
	}

	var previousIdentity [20]byte
	var hasRelay bool
	for lines.keyword() == "r" {
		ip, identity, ok := torPrimaryAddress(lines.take())
		if !ok {
			return nil, lines.invalid("invalid primary relay record")
		}
		if hasRelay && bytes.Compare(previousIdentity[:], identity[:]) >= 0 {
			return nil, lines.invalid("duplicate or out-of-order router status")
		}
		previousIdentity, hasRelay = identity, true
		c.addresses[ip] = struct{}{}
		// Additional addresses are outside primary IPv4 membership.
		for lines.keyword() == "a" {
			lines.take()
		}
		if lines.keyword() != "s" {
			return nil, lines.invalid("missing router status item")
		}
		lines.take()
		for _, optional := range []string{"v", "pr", "w", "p"} {
			if lines.keyword() == optional {
				lines.take()
			}
		}
	}

	if lines.take() != "directory-footer" {
		return nil, lines.invalid("missing directory footer or unexpected router item")
	}
	if lines.keyword() == "bandwidth-weights" {
		lines.take()
	}
	if err := lines.signatures(); err != nil {
		return nil, err
	}
	if lines.err {
		return nil, lines.invalid("")
	}
	return c, nil
}

func parseTorConsensusTime(value string) (time.Time, error) {
	parsed, err := time.Parse(torConsensusTime, value)
	if err != nil || parsed.Format(torConsensusTime) != value {
		return time.Time{}, errors.New("expected a UTC date and time")
	}
	return parsed, nil
}

func torPrimaryAddress(line string) (ip netip.Addr, identity [20]byte, ok bool) {
	fields := strings.Fields(line)
	if len(fields) != 9 || !torSHA1Base64(fields[2], &identity) ||
		!torDecimal(fields[7], 16, false) || !torDecimal(fields[8], 16, true) {
		return ip, identity, false
	}
	var descriptorDigest [20]byte
	if !torSHA1Base64(fields[3], &descriptorDigest) {
		return ip, identity, false
	}
	// The publication fields have no membership semantics in a consensus.
	_, dateErr := parseTorConsensusTime(fields[4] + " " + fields[5])
	ip, ipErr := netip.ParseAddr(fields[6])
	return ip, identity, dateErr == nil && ipErr == nil && ip.Is4()
}

func torDecimal(value string, bits int, allowZero bool) bool {
	n, err := strconv.ParseUint(value, 10, bits)
	return err == nil && (allowZero || n > 0)
}

func torSHA1Base64(value string, digest *[20]byte) bool {
	if len(value) != 27 {
		return false
	}
	n, err := base64.RawStdEncoding.Strict().Decode(digest[:], []byte(value))
	return err == nil && n == len(digest)
}

func torHexDigest(value string) bool {
	var digest [20]byte
	if len(value) != 40 {
		return false
	}
	_, err := hex.Decode(digest[:], []byte(value))
	return err == nil
}

type torConsensusLines struct {
	remaining string
	line      int
	err       bool
}

func torConsensusItem(line string) (key, args string) {
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[:i], strings.TrimLeft(line[i+1:], " \t")
	}
	return line, ""
}

func (l *torConsensusLines) keyword() string {
	line, _, _ := strings.Cut(l.remaining, "\n")
	key, _ := torConsensusItem(line)
	return key
}

func (l *torConsensusLines) take() string {
	line, rest, ended := strings.Cut(l.remaining, "\n")
	l.remaining = rest
	l.line++
	if !ended || len(line) > maxTorConsensusLine || strings.ContainsAny(line, "\x00\r") {
		l.err = true
		return ""
	}
	return line
}

func (l *torConsensusLines) invalid(reason string) error {
	if l.err {
		reason = "incomplete, oversized or invalid line"
	}
	return fmt.Errorf("Tor consensus snapshot at line %d: %s", l.line, reason)
}

func (l *torConsensusLines) signatures() error {
	for {
		key, args := torConsensusItem(l.take())
		fields := strings.Fields(args)
		if len(fields) == 3 && fields[0] == "sha1" {
			fields = fields[1:]
		}
		if key != "directory-signature" || len(fields) != 2 ||
			!torHexDigest(fields[0]) || !torHexDigest(fields[1]) ||
			l.take() != "-----BEGIN SIGNATURE-----" {
			return l.invalid("missing or malformed directory signature")
		}
		var encoded strings.Builder
		for l.remaining != "" && l.keyword() != "-----END" {
			line := l.take()
			if line == "" || encoded.Len()+len(line) > maxTorConsensusLine {
				return l.invalid("malformed signature object")
			}
			encoded.WriteString(line)
		}
		if l.take() != "-----END SIGNATURE-----" {
			return l.invalid("missing signature terminator")
		}
		if sig, err := base64.StdEncoding.Strict().DecodeString(encoded.String()); err != nil || len(sig) == 0 {
			return l.invalid("malformed signature encoding")
		}
		if l.remaining == "" {
			return nil
		}
		if l.keyword() != "directory-signature" {
			return l.invalid("unexpected data after signature")
		}
	}
}
