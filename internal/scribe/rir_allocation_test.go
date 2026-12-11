package scribe

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rirStandardFixture = `# Documentation address space
2|arin|1456704000|7|19810101|20240229|-0500
arin|*|asn|*|1|summary
arin|*|ipv4|*|4|summary
arin|*|ipv6|*|2|summary
arin|US|ipv4|203.0.113.1|1|20220101|allocated
arin|US|ipv6|2001:db8:abcd:8000::|49|20220101|assigned
arin|US|asn|64496|1|00000000|assigned
arin|US|ipv4|192.0.2.3|5|20230701|assigned
arin||ipv4|198.51.100.0|256||reserved
arin||ipv4|203.0.113.2|1||available
arin|US|ipv6|2001:db8::f|128|20220101|assigned`

func TestRIRAllocationReadsSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "delegated-arin-20240229")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(rirStandardFixture, "\n", "\r\n")), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := newRIRAllocation(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		address string
		match   bool
	}{
		{"192.0.2.2", false}, {"192.0.2.3", true}, {"192.0.2.7", true}, {"192.0.2.8", false},
		{"203.0.113.1", true}, {"203.0.113.2", false}, {"198.51.100.42", false},
		{"2001:db8::e", false}, {"2001:db8::f", true}, {"2001:db8::10", false},
		{"2001:db8:abcd:7fff:ffff:ffff:ffff:ffff", false}, {"2001:db8:abcd:8000::", true},
		{"2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", true}, {"2001:db8:abce::", false},
		{"::ffff:192.0.2.3", true}, {"2001:db8::f%eth0", false}, {"", false},
	} {
		t.Run(tc.address, func(t *testing.T) {
			addr, _ := netip.ParseAddr(tc.address)
			registry, date := db.lookup(addr)
			if tc.match && (registry != "arin" || date != "2024-02-29") ||
				!tc.match && (registry != "" || date != "") {
				t.Fatalf("lookup(%v) = %q, %q", addr, registry, date)
			}
		})
	}
}

func TestRIRAllocationOverlappingRecords(t *testing.T) {
	const fixture = `2.3|apnic|20250103|9||20250102|+1000
apnic|*|ipv4|*|6|summary
apnic|*|ipv6|*|3|summary

apnic|AU|ipv4|192.0.2.50|10|00000000|allocated|opaque-a|extension
apnic|AU|ipv4|192.0.2.20|10|20240101|assigned|opaque-b
apnic|AU|ipv4|192.0.2.1|70|20240101|allocated|opaque-c
apnic|AU|ipv4|192.0.2.69|7|20240101|assigned|opaque-d
apnic||ipv4|192.0.2.73|1||reserved
apnic||ipv4|192.0.2.74|1||available|
# Resource records can appear in any order.
apnic|AU|ipv6|2001:db8::|126|20240101|allocated|opaque-e
apnic|AU|ipv6|2001:db8::|126|20240101|assigned|opaque-f
apnic||ipv6|2001:db8::4|126|20240101|assigned|opaque-g
# end of file
`
	db, err := parseRIRAllocation([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.69", "192.0.2.70", "192.0.2.73", "192.0.2.74", "2001:db8::", "2001:db8::3", "2001:db8::8"} {
		if registry, date := db.lookup(netip.MustParseAddr(address)); registry != "" || date != "" {
			t.Errorf("%s unexpectedly reported %q, %q", address, registry, date)
		}
	}
	for _, address := range []string{"192.0.2.1", "192.0.2.19", "192.0.2.30", "192.0.2.60", "192.0.2.71", "192.0.2.75", "2001:db8::4", "2001:db8::7"} {
		if registry, date := db.lookup(netip.MustParseAddr(address)); registry != "apnic" || date != "2025-01-02" {
			t.Errorf("%s reported %q, %q", address, registry, date)
		}
	}
	for _, address := range []string{"192.0.2.20", "192.0.2.29", "192.0.2.50", "192.0.2.59"} {
		if registry, _ := db.lookup(netip.MustParseAddr(address)); registry != "" {
			t.Errorf("%s unexpectedly reported %q", address, registry)
		}
	}
}

func TestRIRAllocationRejectsInvalidSnapshot(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"version", "2|arin", "2.10|arin"},
		{"registry", "2|arin", "2|iana"},
		{"mixed registries", "arin|US|ipv4", "apnic|US|ipv4"},
		{"serial", "1456704000", "-1"},
		{"record limit", "|7|19810101", "|1000001|19810101"},
		{"record count", "|7|19810101", "|8|19810101"},
		{"invalid end date", "|20240229|", "|20230229|"},
		{"undated", "|20240229|", "|00000000|"},
		{"start after end", "|19810101|", "|20240301|"},
		{"offset", "-0500", "-0560"},
		{"summary count", "*|4|summary", "*|5|summary"},
		{"summary missing", "arin|*|asn|*|1|summary", ""},
		{"duplicate summary", "arin|*|asn|*|1|summary", "arin|*|asn|*|1|summary\narin|*|asn|*|1|summary"},
		{"summary syntax", "*|4|summary", "unused|4|summary"},
		{"resource type", "arin|US|asn", "arin|US|other"},
		{"ASN overflow", "64496|1", "4294967295|2"},
		{"IPv4 count zero", "192.0.2.3|5", "192.0.2.3|0"},
		{"IPv4 overflow", "192.0.2.3|5", "192.0.2.3|4294967296"},
		{"IPv4 family", "192.0.2.3|5", "2001:db8::|5"},
		{"IPv6 family", "2001:db8::f|128", "192.0.2.13|24"},
		{"IPv6 length", "2001:db8::f|128", "2001:db8::f|129"},
		{"IPv6 nonaligned", "2001:db8::f|128", "2001:db8::f|126"},
		{"IPv6 zone", "2001:db8::f|128", "2001:db8::f%eth0|128"},
		{"IPv6 mapped", "2001:db8::f|128", "::ffff:192.0.2.13|128"},
		{"inline comment", "20220101|allocated", "20220101|allocated#bad"},
		{"invalid assignment date", "20230701", "20230230"},
		{"status", "20230701|assigned", "20230701|bogus"},
		{"partial tail", "2001:db8::f|128|20220101|assigned", "2001:db8::f|128"},
		{"extra tail", "2001:db8::f|128|20220101|assigned", "2001:db8::f|128|20220101|assigned\nEOF"},
		{"line limit", "# Documentation address space", "#" + strings.Repeat("a", maxRIRAllocationLine)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := parseRIRAllocation([]byte(strings.Replace(rirStandardFixture, tc.old, tc.replacement, 1)))
			if err == nil || db != nil {
				t.Fatalf("invalid snapshot returned %v, %v", db, err)
			}
		})
	}
}

func TestRIRAllocationUnavailable(t *testing.T) {
	db, err := newRIRAllocation("")
	if db != nil || err != nil {
		t.Fatalf("empty configuration returned %v, %v", db, err)
	}
	if registry, date := db.lookup(netip.MustParseAddr("192.0.2.1")); registry != "" || date != "" {
		t.Fatalf("unconfigured lookup returned %q, %q", registry, date)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxRIRAllocationBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{dir, path, filepath.Join(dir, "absent")} {
		if db, err := newRIRAllocation(invalid); err == nil || db != nil {
			t.Errorf("invalid snapshot file %q returned %v, %v", invalid, db, err)
		}
	}
}

func TestRIRAllocationBoundarySweep(t *testing.T) {
	const fixture = `2|afrinic|20250102|8|00000000|20250102|00000
afrinic|*|ipv4|*|4|summary
afrinic|*|ipv6|*|4|summary
afrinic|ZZ|ipv4|192.0.2.5|6|20240101|assigned|opaque-e
afrinic|ZZ|ipv4|192.0.2.5|4|20240101|assigned|opaque-f
afrinic|ZZ|ipv4|192.0.2.12|6|20240101|assigned|opaque-g
afrinic|ZZ|ipv4|192.0.2.14|4|20240101|assigned|opaque-h
afrinic|ZZ|ipv6|::|0|20240101|allocated|opaque-a
afrinic||ipv6|::|128||reserved|
afrinic||ipv6|2001:db8::|128||reserved|
afrinic||ipv6|ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff|128||reserved|
`
	db, err := parseRIRAllocation([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.8", "192.0.2.11", "192.0.2.14", "192.0.2.17", "::",
		"2001:db8::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		if registry, _ := db.lookup(netip.MustParseAddr(address)); registry != "" {
			t.Errorf("%s unexpectedly reported %q", address, registry)
		}
	}
	for _, address := range []string{"192.0.2.9", "192.0.2.10", "192.0.2.12", "192.0.2.13", "::1",
		"2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"} {
		if registry, date := db.lookup(netip.MustParseAddr(address)); registry != "afrinic" || date != "2025-01-02" {
			t.Errorf("%s reported %q, %q", address, registry, date)
		}
	}
	// An eligible IPv6 record can end at the last address in its family.
	withoutLastBlocker := strings.Replace(fixture, "afrinic||ipv6|ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff|128||reserved|",
		"afrinic||ipv6|2001:db8::1|128||reserved|", 1)
	db, err = parseRIRAllocation([]byte(withoutLastBlocker))
	if err != nil {
		t.Fatal(err)
	}
	if registry, _ := db.lookup(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")); registry != "afrinic" {
		t.Fatalf("last IPv6 address reported %q", registry)
	}
}
