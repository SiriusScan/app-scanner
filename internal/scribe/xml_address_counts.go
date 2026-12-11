package scribe

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

const (
	maxXMLReportBytes  = 16 << 20
	maxXMLReportTokens = 1_000_000
	maxXMLReportDepth  = 64
	maxXMLReportHosts  = 100_000
	maxXMLReportRows   = 200_000
	maxXMLAddressCount = 100_000 // Combined IPv4 and IPv6 occurrences, also enforced in Lua.
)

var (
	errXMLReportFile  = errors.New("saved Nmap XML report must be a readable regular file")
	errXMLReportSize  = errors.New("saved Nmap XML report exceeds the byte limit")
	errXMLReportLimit = errors.New("saved Nmap XML report exceeds a structural limit")
	errXMLReportXML   = errors.New("invalid or incomplete saved Nmap XML document")
	errXMLReportHost  = errors.New("invalid or ambiguous host in saved Nmap XML report")
	errXMLReportAddr  = errors.New("invalid address row in saved Nmap XML report")

	xmlReportDeclaration = regexp.MustCompile(`^version[ \t\r\n]*=[ \t\r\n]*("1\.0"|'1\.0')([ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*("(?i:utf-8)"|'(?i:utf-8)'))?([ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*("(yes|no)"|'(yes|no)'))?[ \t\r\n]*$`)
)

// XMLAddressCounts holds occurrence counts from a saved Nmap report. Duplicate
// rows contribute separately, including duplicate rows within the same host.
type XMLAddressCounts struct {
	IPv4 int
	IPv6 int
}

// LoadXMLAddressCounts reads one operator-provisioned report for a startup
// snapshot. An empty path returns nil, nil. Errors withhold both counts and
// omit file paths, decoder diagnostics, and report content. A parsed zero pair
// is returned explicitly. The counts describe saved rows, not current coverage.
func LoadXMLAddressCounts(path string) (*XMLAddressCounts, error) {
	if path == "" {
		return nil, nil
	}
	file, info, err := openSnapshotFile(path)
	if err != nil {
		return nil, errXMLReportFile
	}
	defer file.Close()
	if info.Size() > maxXMLReportBytes {
		return nil, errXMLReportSize
	}
	counts, err := parseXMLAddressCounts(file)
	if err != nil {
		return nil, err
	}
	if err := checkSnapshotFile(file, info); err != nil {
		return nil, errXMLReportFile
	}
	return counts, nil
}

type xmlReportInventory struct {
	depth    int
	rootSeen bool
	doctype  bool
	hostRows int
	addrRows int

	inHost    bool
	leafDepth int
	state     string
	host      XMLAddressCounts
	total     XMLAddressCounts
}

type xmlReportReader struct {
	*bufio.Reader
	outsideRoot bool
	nonSpace    bool
	quote       byte
	afterValue  bool
	noSeparator bool
}

func (r *xmlReportReader) ReadByte() (byte, error) {
	b, err := r.Reader.ReadByte()
	if err == nil {
		switch {
		case r.quote != 0:
			if b == r.quote {
				r.quote, r.afterValue = 0, true
			}
		case r.afterValue:
			if b != ' ' && b != '\t' && b != '\n' && b != '\r' && b != '/' && b != '>' {
				r.noSeparator = true
			}
			r.afterValue = false
		case b == '\'' || b == '"':
			r.quote = b
		}
	}
	if r.outsideRoot && err == nil {
		// A leading '<' belongs to markup or the decoder's one-byte
		// lookahead. Other characters distinguish literal whitespace
		// from a CDATA section or escaped character outside the root.
		switch b {
		case ' ', '\t', '\r', '\n', '<':
		default:
			r.nonSpace = true
		}
	}
	return b, err
}

func parseXMLAddressCounts(reader io.Reader) (*XMLAddressCounts, error) {
	// The extra byte distinguishes a report exactly at the limit from a longer
	// report, including one with large trailing whitespace or a growing file.
	limited := &io.LimitedReader{R: reader, N: maxXMLReportBytes + 1}
	buffered := bufio.NewReader(limited)
	if prefix, _ := buffered.Peek(3); bytes.Equal(prefix, []byte("\xef\xbb\xbf")) {
		_, _ = buffered.Discard(3)
	}
	source := &xmlReportReader{Reader: buffered}
	raw := xml.NewDecoder(source)
	decoder := xml.NewTokenDecoder(&xmlNamespaceTokens{decoder: raw, prefixes: map[string]int{"xml": 1}})
	var inventory xmlReportInventory
	for tokens := 0; ; tokens++ {
		source.outsideRoot, source.nonSpace = inventory.depth == 0, false
		source.quote, source.afterValue, source.noSeparator = 0, false, false
		offset := raw.InputOffset()
		token, err := decoder.Token()
		if limited.N == 0 {
			return nil, errXMLReportSize
		}
		if err == io.EOF {
			if !inventory.rootSeen || inventory.depth != 0 {
				return nil, errXMLReportXML
			}
			return &inventory.total, nil
		}
		if err != nil {
			return nil, errXMLReportXML
		}
		if tokens == maxXMLReportTokens {
			return nil, errXMLReportLimit
		}
		if _, text := token.(xml.CharData); text && source.nonSpace {
			return nil, errXMLReportXML
		}
		// encoding/xml accepts attributes with no whitespace between them.
		if _, start := token.(xml.StartElement); start && source.noSeparator {
			return nil, errXMLReportXML
		}
		if err := inventory.consume(token, offset); err != nil {
			return nil, err
		}
	}
}

func (inv *xmlReportInventory) consume(token xml.Token, offset int64) error {
	switch token := token.(type) {
	case xml.StartElement:
		return inv.start(token)
	case xml.EndElement:
		return inv.end()
	case xml.CharData:
		if (inv.depth <= 1 || inv.inHost && inv.depth == 2 || inv.leafDepth != 0) &&
			len(bytes.Trim(token, " \t\r\n")) != 0 {
			return errXMLReportXML
		}
	case xml.Directive:
		// Nmap's renderer emits a bare DOCTYPE. Reject declarations with
		// subsets or external references rather than interpreting them.
		if inv.rootSeen || inv.doctype || string(token) != "DOCTYPE nmaprun" {
			return errXMLReportXML
		}
		inv.doctype = true
	case xml.ProcInst:
		if strings.EqualFold(token.Target, "xml") &&
			(token.Target != "xml" || offset != 0 || !xmlReportDeclaration.Match(token.Inst)) {
			return errXMLReportXML
		}
	}
	return nil
}

func (inv *xmlReportInventory) start(element xml.StartElement) error {
	inv.depth++
	if inv.depth > maxXMLReportDepth {
		return errXMLReportLimit
	}
	if inv.leafDepth != 0 {
		return errXMLReportXML
	}
	if !validXMLReportAttributes(element.Attr) {
		return errXMLReportXML
	}
	if inv.depth == 1 {
		if inv.rootSeen || element.Name != (xml.Name{Local: "nmaprun"}) {
			return errXMLReportXML
		}
		inv.rootSeen = true
	}
	if inv.depth == 2 && element.Name == (xml.Name{Local: "host"}) {
		inv.hostRows++
		if inv.hostRows > maxXMLReportHosts {
			return errXMLReportLimit
		}
		inv.inHost = true
		inv.state = ""
		inv.host = XMLAddressCounts{}
	}
	if inv.depth != 3 || !inv.inHost || element.Name.Space != "" {
		return nil
	}
	switch element.Name.Local {
	case "status":
		if inv.state != "" {
			return errXMLReportHost
		}
		inv.state = xmlReportAttr(element.Attr, "state")
		switch inv.state {
		case "up", "down", "unknown", "skipped":
			inv.leafDepth = inv.depth
		default:
			return errXMLReportHost
		}
	case "address":
		inv.addrRows++
		if inv.addrRows > maxXMLReportRows {
			return errXMLReportLimit
		}
		if xmlReportAttr(element.Attr, "addrtype") == "mac" {
			return nil
		}
		inv.leafDepth = inv.depth
		return inv.addAddress(element.Attr)
	}
	return nil
}

func (inv *xmlReportInventory) end() error {
	if inv.depth == inv.leafDepth {
		inv.leafDepth = 0
	}
	if inv.depth == 2 && inv.inHost {
		inv.inHost = false
		if inv.state == "" {
			return errXMLReportHost
		}
		if inv.state == "up" {
			if inv.host.IPv4+inv.host.IPv6 == 0 {
				return errXMLReportHost
			}
			inv.total.IPv4 += inv.host.IPv4
			inv.total.IPv6 += inv.host.IPv6
			if inv.total.IPv4+inv.total.IPv6 > maxXMLAddressCount {
				return errXMLReportLimit
			}
		}
	}
	inv.depth--
	return nil
}

func (inv *xmlReportInventory) addAddress(attrs []xml.Attr) error {
	literal := xmlReportAttr(attrs, "addr")
	if len(literal) > 45 { // Maximum IPv6 literal length with an embedded IPv4 address.
		return errXMLReportAddr
	}
	ip, err := netip.ParseAddr(literal)
	if err != nil || ip.Zone() != "" {
		return errXMLReportAddr
	}
	switch xmlReportAttr(attrs, "addrtype") {
	case "ipv4":
		if !ip.Is4() {
			return errXMLReportAddr
		}
		inv.host.IPv4++
	case "ipv6":
		if !ip.Is6() {
			return errXMLReportAddr
		}
		inv.host.IPv6++
	default:
		return errXMLReportAddr
	}
	return nil
}

func xmlReportAttr(attrs []xml.Attr, name string) string {
	for _, attr := range attrs {
		if attr.Name.Space == "" && attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}

func validXMLReportAttributes(attrs []xml.Attr) bool {
	// Check for duplicates after the decoder resolves namespace aliases.
	seen := make(map[xml.Name]struct{}, len(attrs))
	for _, attr := range attrs {
		if _, duplicate := seen[attr.Name]; duplicate {
			return false
		}
		seen[attr.Name] = struct{}{}
	}
	return true
}
