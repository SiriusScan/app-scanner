package scribe

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const savedXMLV4Row = `<address addr="192.0.2.1" addrtype="ipv4"/>`

func TestLoadXMLAddressCounts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private-sentinel.xml")
	if counts, err := LoadXMLAddressCounts(""); counts != nil || err != nil {
		t.Fatalf("unconfigured = %+v, %v", counts, err)
	}
	badPaths := []string{path, dir}
	if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
		fifo := filepath.Join(dir, "fifo.xml")
		if err := exec.Command(mkfifo, fifo).Run(); err != nil {
			t.Fatal(err)
		}
		badPaths = append(badPaths, fifo)
	}
	for _, bad := range badPaths {
		if counts, err := LoadXMLAddressCounts(bad); counts != nil || !errors.Is(err, errXMLReportFile) {
			t.Errorf("invalid file = %+v, %v", counts, err)
		}
	}

	// Abbreviated from the Nmap Network Scanning XML output example, with
	// documentation addresses and no executed scan:
	// https://nmap.org/book/output-formats-xml-output.html#output-formats-xml
	report := `<?xml version="1.0"?>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap scan example -->
<nmaprun scanner="nmap" xmloutputversion="1.03">
 <scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
 <verbose level="0"/>
 <debugging level="0"/>
 <host starttime="1315618421" endtime="1315618434">
  <status state="up" reason="echo-reply"/>
  <address addr="192.0.2.1" addrtype="ipv4"/>
  <ports><extraports state="closed" count="999"/></ports>
 </host>
 <runstats>
  <finished time="1315618434" elapsed="13.66" exit="success"/>
  <hosts up="1" down="0" total="1"/>
 </runstats>
</nmaprun>
`
	if err := os.WriteFile(path, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	counts, err := LoadXMLAddressCounts(path)
	if err != nil || counts == nil || *counts != (XMLAddressCounts{IPv4: 1}) {
		t.Fatalf("saved report = %+v, %v", counts, err)
	}
	if err := os.WriteFile(path, []byte("<nmaprun/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if *counts != (XMLAddressCounts{IPv4: 1}) {
		t.Fatalf("previous snapshot changed to %+v", counts)
	}
	zero, err := LoadXMLAddressCounts(path)
	if err != nil || zero == nil || *zero != (XMLAddressCounts{}) {
		t.Fatalf("zero report = %+v, %v", zero, err)
	}
}

func TestParseXMLAddressCountsOccurrences(t *testing.T) {
	// The XML declaration, bare DOCTYPE, and stylesheet PI follow the current
	// Nmap renderer. All rows below are synthetic.
	// https://github.com/nmap/nmap/blob/master/xml.cc
	report := "\xef\xbb\xbf" + `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="https://example.invalid/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" xmlns:extra="urn:example">
  <hosthint><status state="up"/>` + savedXMLV4Row + `</hosthint>
  <extra:host><status state="up"/>` + savedXMLV4Row + `</extra:host>
  <prescript><host><status state="up"/>` + savedXMLV4Row + `</host></prescript>
  <host>
    <status state="up"/>
    ` + savedXMLV4Row + savedXMLV4Row + `
    <address addrtype="ipv6" addr="2001:DB8::1"/>
    <address addr="not validated" addrtype="mac"/>
    <extra:address addr="bad" addrtype="ipv4"/>
    <hostscript><status state="down"/><address addr="bad" addrtype="ipv6"/></hostscript>
  </host>
  <host>
    ` + savedXMLV4Row + `
    <address addr="::ffff:192.0.2.1" addrtype="ipv6"/>
    <status state="up"/>
  </host>
  <host><status state="down"/>` + savedXMLV4Row + `</host>
  <host><status state="unknown"/>` + savedXMLV4Row + `</host>
  <host><status state="skipped"/>` + savedXMLV4Row + `</host>
  <runstats><hosts up="99" down="0" total="99"/></runstats>
</nmaprun>
<!-- trailing comment -->
<?unrelated accepted?>
`
	counts, err := parseXMLAddressCounts(strings.NewReader(report))
	if err != nil || counts == nil || *counts != (XMLAddressCounts{IPv4: 3, IPv6: 2}) {
		t.Fatalf("occurrences = %+v, %v", counts, err)
	}
}

func TestParseXMLAddressCountsWithholdsPairOnInvalidReport(t *testing.T) {
	up := `<status state="up"/>`
	knownGoodHost := "<host>" + up + savedXMLV4Row + "</host>"
	for _, tc := range []struct {
		name   string
		report string
		want   error
	}{
		{"empty", "", errXMLReportXML},
		{"wrong root", "<example>" + knownGoodHost + "</example>", errXMLReportXML},
		{"missing separators", "<nmaprun>" + knownGoodHost + `<host><status state="up"/><address addrtype="ipv4"addr="192.0.2.1"/></host></nmaprun>`, errXMLReportXML},
		{"undeclared element prefix", "<nmaprun>" + knownGoodHost + "<p:host/></nmaprun>", errXMLReportXML},
		{"undeclared attribute prefix", "<nmaprun>" + knownGoodHost + `<extra p:host="x"/></nmaprun>`, errXMLReportXML},
		{"prefix outside its scope", "<nmaprun>" + knownGoodHost + `<foo xmlns:p="urn:test"><p:x/></foo><p:x/></nmaprun>`, errXMLReportXML},
		{"invalid reserved binding", `<nmaprun xmlns:xml="urn:test">` + knownGoodHost + "</nmaprun>", errXMLReportXML},
		{"namespaced root", `<nmaprun xmlns="urn:example"/>`, errXMLReportXML},
		{"prefixed empty namespace", `<p:nmaprun xmlns:p=""/>`, errXMLReportXML},
		{"second root", "<nmaprun>" + knownGoodHost + "</nmaprun><nmaprun/>", errXMLReportXML},
		{"outside text", "<nmaprun/>private-sentinel", errXMLReportXML},
		{"outside escaped space", "<nmaprun/>&#x20;", errXMLReportXML},
		{"outside whitespace CDATA", "<nmaprun/> <![CDATA[ ]]>", errXMLReportXML},
		{"trailing truncated element", "<nmaprun/><priv", errXMLReportXML},
		{"trailing malformed comment", "<nmaprun/><!--", errXMLReportXML},
		{"trailing XML declaration", `<nmaprun/><?xml version="1.0"?>`, errXMLReportXML},
		{"malformed XML declaration", `<?xml?><nmaprun/>`, errXMLReportXML},
		{"no matching close", "<nmaprun>" + knownGoodHost, errXMLReportXML},
		{"mismatched close", "<nmaprun>" + knownGoodHost + "</other>", errXMLReportXML},
		{"internal entity", `<!DOCTYPE nmaprun [<!ENTITY x "private-sentinel">]><nmaprun/>`, errXMLReportXML},
		{"external doctype", `<!DOCTYPE nmaprun SYSTEM "file:///private-sentinel"><nmaprun/>`, errXMLReportXML},
		{"unrecognized state", `<host><status state="private-sentinel"/>` + savedXMLV4Row + "</host>", errXMLReportHost},
		{"missing status", "<host>" + savedXMLV4Row + "</host>", errXMLReportHost},
		{"nested status", "<host><hostscript>" + up + "</hostscript>" + savedXMLV4Row + "</host>", errXMLReportHost},
		{"namespaced state", `<host><status xmlns:p="urn:test" p:state="up"/>` + savedXMLV4Row + "</host>", errXMLReportHost},
		{"duplicate status", "<host>" + up + up + savedXMLV4Row + "</host>", errXMLReportHost},
		{"duplicate state attribute", `<host><status state="up" state="down"/>` + savedXMLV4Row + "</host>", errXMLReportXML},
		{"nonempty status", `<host><status state="up"><extra/></status>` + savedXMLV4Row + "</host>", errXMLReportXML},
		{"up without address", "<host>" + up + "</host>", errXMLReportHost},
		{"up with MAC only", "<host>" + up + `<address addrtype="mac"/></host>`, errXMLReportHost},
		{"only nested address", "<host>" + up + "<hostscript>" + savedXMLV4Row + "</hostscript></host>", errXMLReportHost},
		{"missing address type", "<host>" + up + `<address addr="192.0.2.1"/></host>`, errXMLReportAddr},
		{"missing address literal", "<host>" + up + `<address addrtype="ipv4"/></host>`, errXMLReportAddr},
		{"unknown address type", "<host>" + up + `<address addrtype="name" addr="private-sentinel.invalid"/></host>`, errXMLReportAddr},
		{"bad literal", "<host>" + up + `<address addrtype="ipv4" addr="private-sentinel.invalid"/></host>`, errXMLReportAddr},
		{"v6 literal as v4", "<host>" + up + `<address addrtype="ipv4" addr="2001:db8::1"/></host>`, errXMLReportAddr},
		{"v4 literal as v6", "<host>" + up + `<address addrtype="ipv6" addr="192.0.2.1"/></host>`, errXMLReportAddr},
		{"v6 with zone", "<host>" + up + `<address addrtype="ipv6" addr="fe80::1%private-sentinel"/></host>`, errXMLReportAddr},
		{"bad down-host address", `<host><status state="down"/><address addrtype="ipv4" addr="bad"/></host>`, errXMLReportAddr},
		{"duplicate addr", "<host>" + up + `<address addrtype="ipv4" addr="192.0.2.1" addr="192.0.2.2"/></host>`, errXMLReportXML},
		{"nonempty address", "<host>" + up + `<address addrtype="ipv4" addr="192.0.2.1">private-sentinel</address></host>`, errXMLReportXML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := tc.report
			if strings.HasPrefix(report, "<host>") {
				report = "<nmaprun>" + knownGoodHost + report + "</nmaprun>"
			}
			counts, err := parseXMLAddressCounts(strings.NewReader(report))
			if counts != nil || !errors.Is(err, tc.want) {
				t.Fatalf("invalid input = %+v, %v, want nil, %v", counts, err, tc.want)
			}
			if strings.Contains(err.Error(), "private-sentinel") || strings.Contains(err.Error(), "192.0.2.") {
				t.Fatalf("XML content leaked in error: %v", err)
			}
		})
	}
}

func TestParseXMLAddressCountsLimits(t *testing.T) {
	const root = "<nmaprun/>"
	if counts, err := parseXMLAddressCounts(strings.NewReader(root + strings.Repeat(" ", maxXMLReportBytes-len(root)))); err != nil || counts == nil {
		t.Fatalf("report exactly at byte limit = %+v, %v", counts, err)
	}
	for _, tc := range []struct {
		name   string
		prefix string
		item   string
		n      int
		suffix string
		want   error
	}{
		{"bytes", root, " ", maxXMLReportBytes - len(root) + 1, "", errXMLReportSize},
		{"tokens", "<nmaprun>", "<!--x-->", maxXMLReportTokens - 1, "</nmaprun>", errXMLReportLimit},
		{"depth", "<nmaprun>", "<a>", maxXMLReportDepth, "", errXMLReportLimit},
		{"hosts", "<nmaprun>", `<host><status state="down"/></host>`, maxXMLReportHosts + 1, "</nmaprun>", errXMLReportLimit},
		{"address rows", `<nmaprun><host><status state="up"/>`, `<address addrtype="mac"/>`, maxXMLReportRows + 1, savedXMLV4Row + "</host></nmaprun>", errXMLReportLimit},
		{"address count", `<nmaprun><host><status state="up"/>`, savedXMLV4Row, maxXMLAddressCount + 1, "</host></nmaprun>", errXMLReportLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := tc.prefix + strings.Repeat(tc.item, tc.n) + tc.suffix
			counts, err := parseXMLAddressCounts(strings.NewReader(report))
			if counts != nil || !errors.Is(err, tc.want) {
				t.Fatalf("oversized input = %+v, %v, want nil, %v", counts, err, tc.want)
			}
		})
	}
}
