package scribe

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	rdapTestName         = "example.test"
	rdapTestHeader       = `"objectClassName":"domain","ldhName":"example.test"`
	rdapTestRegistration = `{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}`
	rdapTestExpiration   = `{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}`
)

func writeRDAPDomainTestFile(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private-sentinel.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRDAPDomainPublishedFigure(t *testing.T) {
	// RFC 9083 §5.3, Figure 24, serialized as JSON from the published figure.
	snapshot, err := LoadRDAPDomainSnapshot("testdata/rdap-domain-rfc9083-figure24.json", "FÓO.EXAMPLE.")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"registration_date":        "1990-12-31T23:59:59Z",
		"registry_expiration_date": "2016-12-31T23:59:59Z",
	}
	for _, hostname := range []string{"fóo.example", "fo\u0301o.example", "XN--FO-5JA.example."} {
		got := snapshot.Lookup(hostname)
		if !maps.Equal(got, want) {
			t.Fatalf("Lookup(%q) = %#v, want %#v", hostname, got, want)
		}
		delete(got, "registration_date")
	}
	for _, hostname := range []string{"", "192.0.2.1", "2001:db8::1", "example", "foo.example",
		"fõo.example", "www.fóo.example", "fóo.example.evil", "fóo.example..", ".fóo.example",
		"fóo.example ", "fóo.example。", "fóo．example", "https://fóo.example", "fóo.example:443",
	} {
		if got := snapshot.Lookup(hostname); got != nil {
			t.Errorf("Lookup(%q) = %#v, want nil", hostname, got)
		}
	}
}

func TestRDAPDomainEventIsolation(t *testing.T) {
	registration := map[string]any{"registration_date": "2020-01-01T00:00:00Z"}
	expiration := map[string]any{"registry_expiration_date": "2030-01-01T00:00:00Z"}
	for _, test := range []struct {
		name   string
		events string
		want   map[string]any
	}{
		{"registration only", rdapTestRegistration, registration},
		{"expiration only", rdapTestExpiration, expiration},
		{"malformed registration followed by valid", `{"eventAction":"registration"},` + rdapTestRegistration + "," + rdapTestExpiration, expiration},
		{"malformed expiration follows valid", rdapTestRegistration + "," + rdapTestExpiration + `,{"eventAction":"expiration","eventDate":null}`, registration},
		{"malformed expiration even after unrelated", rdapTestRegistration + `,{"eventAction":"last changed"},{"eventAction":"expiration","eventDate":[]}`, registration},
		{"conflicting registration", rdapTestRegistration + `,{"eventAction":"registration","eventDate":"2020-01-01T00:00:01Z"},` + rdapTestExpiration, expiration},
		{"conflicting expiration beyond nanoseconds", rdapTestRegistration + `,{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00.0000000001Z"},{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00.0000000002Z"}`, registration},
		{"equivalent expiration beyond nanoseconds", `{"eventAction":"expiration","eventDate":"2029-12-31t23:00:00.012345678901000-01:00"},{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00.012345678901Z"}`, map[string]any{"registry_expiration_date": "2030-01-01T00:00:00.012345678901Z"}},
		{"equivalent leap seconds", `{"eventAction":"expiration","eventDate":"2017-01-01T05:29:60.100+05:30"},{"eventAction":"expiration","eventDate":"2016-12-31T23:59:60.1Z"}`, map[string]any{"registry_expiration_date": "2016-12-31T23:59:60.1Z"}},
		{"distinct leap and normal seconds", `{"eventAction":"registration","eventDate":"2016-12-31T23:59:60Z"},{"eventAction":"registration","eventDate":"2017-01-01T00:00:00Z"}`, nil},
		{"unrelated top-level events", `{"eventAction":"registrar expiration","eventDate":"2030-01-01T00:00:00Z"},{"eventAction":"last changed","eventDate":"2030-01-01T00:00:00Z"},{"eventAction":"Expiration","eventDate":"2030-01-01T00:00:00Z"}`, nil},
		{"missing usable event actions", `null,{"eventDate":"2030-01-01T00:00:00Z"},{"eventAction":["registration"],"eventDate":"2030-01-01T00:00:00Z"}`, nil},
		{"empty events", "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Nested actions conflict with the top-level dates and must be ignored.
			doc := `{` + rdapTestHeader + `,"events":[` + test.events + `],"entities":[{"events":[` + rdapTestExpiration +
				`]}],"nameservers":[{"events":[` + rdapTestRegistration + `]}],"contact":"private-sentinel"}`
			snapshot, err := LoadRDAPDomainSnapshot(writeRDAPDomainTestFile(t, doc), rdapTestName)
			if err != nil {
				t.Fatal(err)
			}
			got := snapshot.Lookup(rdapTestName)
			if !maps.Equal(got, test.want) || (test.want == nil && got != nil) {
				t.Fatalf("Lookup() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestRDAPDomainDateNormalization(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"2024-02-29T00:30:00.900000000000+01:00", "2024-02-28T23:30:00.9Z"},
		{"2024-02-29t00:00:00.0z", "2024-02-29T00:00:00Z"},
		{"2024-02-29T00:00:00-00:00", "2024-02-29T00:00:00Z"},
		{"2024-02-29T00:00:00+23:59", "2024-02-28T00:01:00Z"},
		{"0000-01-01T00:00:00Z", "0000-01-01T00:00:00Z"},
		{"9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"},
	} {
		if got := normalizeRDAPDomainDate(test.input); got != test.want {
			t.Errorf("normalizeRDAPDomainDate(%q) = %q, want %q", test.input, got, test.want)
		}
	}
	for _, input := range []string{
		"", "20240101", "2024-01-01", "2024-01-01T01:01:01", "2024-1-01T01:01:01Z",
		"2024-01-01T1:01:01Z", "2024-01-01T01:01:01,Z", "2024-01-01T01:01:01,2Z",
		"2024-01-01T01:01:01.Z", "2024-01-01T01:01:01Z\n", " 2024-01-01T01:01:01Z",
		"2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T00:00:61Z",
		"2016-12-31T22:59:60Z", "2024-12-31T23:59:60Z", "2023-02-29T00:00:00Z",
		"2024-01-01T00:00:00+24:00", "2024-01-01T00:00:00-00:60",
		"9999-12-31T23:59:59-00:01", "0000-01-01T00:00:00+00:01",
	} {
		if got := normalizeRDAPDomainDate(input); got != "" {
			t.Errorf("normalizeRDAPDomainDate(%q) = %q, want empty", input, got)
		}
	}
	limit := "2024-01-01T00:00:00." + strings.Repeat("1", maxRDAPDomainDateSize-21)
	if got := normalizeRDAPDomainDate(limit + "Z"); got != limit+"Z" {
		t.Errorf("fraction at the limit changed: %q", got)
	}
	if got := normalizeRDAPDomainDate(limit + "1Z"); got != "" {
		t.Errorf("fraction above the limit was retained: %q", got)
	}
}

func TestRDAPDomainNameValidation(t *testing.T) {
	for _, test := range []struct{ fields, configured string }{
		{`"ldhName":"XN--BCHER-KVA.Example."`, "Bücher.example"},
		{`"unicodeName":"bücher.EXAMPLE"`, "xn--bcher-kva.example."},
		{`"ldhName":"xn--fa-hia.example","unicodeName":"faß.example"`, "faß.example"},
		{`"ldhName":"www.example.test"`, "www.example.test"},
	} {
		doc := `{"objectClassName":"domain",` + test.fields + `,"events":[` + rdapTestRegistration + `]}`
		snapshot, err := LoadRDAPDomainSnapshot(writeRDAPDomainTestFile(t, doc), test.configured)
		if err != nil {
			t.Errorf("Load(%q, %q): %v", test.fields, test.configured, err)
			continue
		}
		if got := snapshot.Lookup(test.configured); got["registration_date"] != "2020-01-01T00:00:00Z" {
			t.Errorf("Lookup(%q) = %#v", test.configured, got)
		}
	}
	for _, input := range []string{
		".", "example..test", "example.test..", ".example.test", "example.test:53", "example.test/",
		"192.0.2.1", "192.000.2.1", "2001:db8::1", "[2001:db8::1]", "127", "*.example.test",
		"-example.test", "example-.test", "_example.test", "xn--.test", "xn--abc-.test",
		"ex\u200dample.test", "aא.test", "example.test\x00", "example.test\xff",
		strings.Repeat("a", 64) + ".test", strings.Repeat("a", 64) + strings.Repeat(".a", 100),
	} {
		if got := normalizeRDAPDomainName(input); got != "" {
			t.Errorf("normalizeRDAPDomainName(%q) = %q, want empty", input, got)
		}
	}
}

func TestRDAPDomainRejectsInvalidDocuments(t *testing.T) {
	doc := `{` + rdapTestHeader + `,"events":[` + rdapTestRegistration + `]}`
	for _, test := range []struct{ name, data string }{
		{"empty", ""},
		{"truncated", doc[:len(doc)-1]},
		{"trailing JSON", doc + " {}"},
		{"trailing garbage", doc + " x"},
		{"invalid UTF-8", `{` + rdapTestHeader + `,"unknown":"` + "\xff" + `"}`},
		{"array", "[" + doc + "]"},
		{"null", "null"},
		{"wrong class", `{"objectClassName":"entity","ldhName":"example.test"}`},
		{"missing class", `{"ldhName":"example.test"}`},
		{"error", `{"errorCode":404,"title":"private-sentinel"}`},
		{"search", `{"domainSearchResults":[` + doc + `]}`},
		{"object and error", `{` + rdapTestHeader + `,"errorCode":null}`},
		{"object and search", `{` + rdapTestHeader + `,"nameserverSearchResults":[]}`},
		{"duplicate class", `{` + rdapTestHeader + `,"objectClassName":"domain"}`},
		{"escaped duplicate name", `{` + rdapTestHeader + `,"ldh\u004eame":"example.test"}`},
		{"duplicate Unicode name", `{` + rdapTestHeader + `,"unicodeName":"example.test","unicodeName":"example.test"}`},
		{"duplicate events", `{` + rdapTestHeader + `,"events":[],"events":[]}`},
		{"duplicate action", `{` + rdapTestHeader + `,"events":[{"eventAction":"registration","eventAction":"expiration"}]}`},
		{"duplicate date", `{` + rdapTestHeader + `,"events":[{"eventAction":"registration","eventDate":null,"eventDate":null}]}`},
		{"missing names", `{"objectClassName":"domain"}`},
		{"parent mismatch", `{"objectClassName":"domain","ldhName":"test"}`},
		{"subdomain mismatch", `{"objectClassName":"domain","ldhName":"www.example.test"}`},
		{"Unicode disagrees", `{` + rdapTestHeader + `,"unicodeName":"other.test"}`},
		{"Unicode soft hyphen", `{` + rdapTestHeader + `,"unicodeName":"exam\u00adple.test"}`},
		{"Unicode null", `{` + rdapTestHeader + `,"unicodeName":null}`},
		{"ldhName null", `{"objectClassName":"domain","ldhName":null,"unicodeName":"example.test"}`},
		{"excess root dots", `{"objectClassName":"domain","ldhName":"example.test.."}`},
		{"events null", `{` + rdapTestHeader + `,"events":null}`},
		{"events object", `{` + rdapTestHeader + `,"events":{}}`},
		{"trailing comma", `{` + rdapTestHeader + `,"events":[` + rdapTestRegistration + `,]}`},
		{"oversize", doc + strings.Repeat(" ", maxRDAPDomainBytes-len(doc)+1)},
		{"too deep", `{` + rdapTestHeader + `,"ignored":` + strings.Repeat("[", maxRDAPDomainDepth) + "0" + strings.Repeat("]", maxRDAPDomainDepth) + "}"},
		{"too many values", `{` + rdapTestHeader + `,"ignored":[` + strings.Repeat("0,", maxRDAPDomainValues) + "0]}"},
		{"too many events", `{` + rdapTestHeader + `,"events":[` + strings.Repeat("null,", maxRDAPDomainEvents) + "null]}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := LoadRDAPDomainSnapshot(writeRDAPDomainTestFile(t, test.data), rdapTestName)
			if err == nil || snapshot != nil {
				t.Fatalf("Load() = %#v, %v, want error", snapshot, err)
			}
			if strings.Contains(err.Error(), "private-sentinel") {
				t.Errorf("Load leaked data: %v", err)
			}
		})
	}
	for _, test := range []struct{ name, data, configured string }{
		{"Unicode NFD label", `{"objectClassName":"domain","ldhName":"xn--bcher-kva.example","unicodeName":"bu\u0308cher.example"}`, "xn--bcher-kva.example"},
		{"Unicode uppercase U-label", `{"objectClassName":"domain","ldhName":"xn--bcher-kva.example","unicodeName":"BÜCHER.example"}`, "xn--bcher-kva.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := LoadRDAPDomainSnapshot(writeRDAPDomainTestFile(t, test.data), test.configured)
			if err == nil || snapshot != nil {
				t.Fatalf("Load() = %#v, %v, want error", snapshot, err)
			}
		})
	}
}

func TestRDAPDomainDisabledAndUnavailable(t *testing.T) {
	var nilSnapshot *RDAPDomainSnapshot
	if got := nilSnapshot.Lookup(rdapTestName); got != nil {
		t.Fatalf("Lookup on a nil snapshot = %#v, want nil", got)
	}
	if snapshot, err := LoadRDAPDomainSnapshot("", ""); snapshot != nil || err != nil {
		t.Fatalf("Load disabled = %#v, %v, want nil, nil", snapshot, err)
	}
	if snapshot, err := LoadRDAPDomainSnapshot(writeRDAPDomainTestFile(t, `{`+rdapTestHeader+`}`), rdapTestName); err != nil || snapshot == nil || snapshot.Lookup(rdapTestName) != nil {
		t.Fatalf("Load without events = %#v, %v, want usable empty snapshot", snapshot, err)
	}
	directory := t.TempDir()
	missing := filepath.Join(directory, "absent")
	for _, pair := range [][2]string{{missing, ""}, {"", rdapTestName}, {missing, rdapTestName}, {directory, rdapTestName}} {
		if snapshot, err := LoadRDAPDomainSnapshot(pair[0], pair[1]); snapshot != nil || err == nil {
			t.Errorf("Load(%q, %q) = %#v, %v, want error", pair[0], pair[1], snapshot, err)
		}
	}
}
