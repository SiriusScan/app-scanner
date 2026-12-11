package scribe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCRTShTestSnapshot(t *testing.T, report string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private-path.json")
	if err := os.WriteFile(path, []byte(report), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCRTShSnapshotCountsDistinctSubdomains(t *testing.T) {
	report := `[
		{"issuer_ca_id":123,"common_name":"ignored.example.org","name_value":"WWW.Example.ORG.\r\n*.www.example.org\n*.Deep.Sub.Example.Org\nexample.org\n*.example.org","id":1,"serial_number":"123"},
		{"name_value":"mail.example.org\n*.Mail.Example.Org.\nnotexample.org\nexample.org.evil.test\n*. *.no.example.org\n*.*.no.example.org\nno.*.example.org"},
		{"name_value":"_sip.example.org\na..example.org\n-a.example.org\na-.example.org\nexample.org..\nK.example.org\nalice@x.example.org\nhttps://x.example.org\ninvalid identity x.example.org\n203.0.113.1\n2001:db8::1"},
		{"name_value":"123.example.org","metadata":{"name_value":"ignored.example.org"}}
	]`
	path := writeCRTShTestSnapshot(t, report)
	snapshot, err := LoadCRTShSnapshot(path, "Example.ORG.")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.org", "EXAMPLE.Org."} {
		if count, ok := snapshot.Lookup(host); !ok || count != 4 {
			t.Errorf("Lookup(%q) = %d, %t, want 4, true", host, count, ok)
		}
	}
	for _, host := range []string{"", "scan", "org", "www.example.org", "example.org.evil.test",
		"notexample.org", "example.org..", " example.org", "*.example.org", "203.0.113.1", "2001:db8::1"} {
		if count, ok := snapshot.Lookup(host); ok || count != 0 {
			t.Errorf("Lookup(%q) = %d, %t, want 0, false", host, count, ok)
		}
	}
}

func TestCRTShSnapshotValidZeroAndDisabled(t *testing.T) {
	for _, report := range []string{"[]\r\n ", `[{"name_value":"example.org\nnot-dns"},{"name_value":""}]`} {
		snapshot, err := LoadCRTShSnapshot(writeCRTShTestSnapshot(t, report), "example.org")
		if err != nil {
			t.Fatal(err)
		}
		if count, ok := snapshot.Lookup("example.org"); !ok || count != 0 {
			t.Fatalf("Lookup = %d, %t, want 0, true", count, ok)
		}
	}
	snapshot, err := LoadCRTShSnapshot("", "")
	if err != nil || snapshot != nil {
		t.Fatalf("disabled snapshot = %v, %v", snapshot, err)
	}
	if count, ok := snapshot.Lookup("example.org"); ok || count != 0 {
		t.Fatalf("nil Lookup = %d, %t, want 0, false", count, ok)
	}
}

func TestCRTShSnapshotRejectsMalformedReports(t *testing.T) {
	for _, report := range []string{
		"", " ", "null", "{}", "[null]", "[[]]", "[{}]",
		`[{"common_name":"private-sentinel"}]`,
		`[{"name_value":null}]`, `[{"name_value":123}]`, `[{"name_value":[]}]`,
		`[{"name_value":{} }]`, `[{"name_value":"a.example.org","name_value":"a.example.org"}]`,
		`[{"name_value":"a.example.org","name_valu\u0065":"private-sentinel"}]`,
		`[{"name_value":"a.example.org"},{"name_value":"private-sentinel"}`,
		`[{"name_value":"a.example.org"},]`, `[{"name_value":"a.example.org",}]`,
		`[{"name_value":"a.example.org","metadata":[1,]}]`,
		`[{"name_value":"a.example.org"}] []`, `[] "private-sentinel"`,
		"[{\"name_value\":\"\xff\"}]",
	} {
		t.Run(report, func(t *testing.T) {
			path := writeCRTShTestSnapshot(t, report)
			snapshot, err := LoadCRTShSnapshot(path, "example.org")
			if err == nil || snapshot != nil {
				t.Fatalf("snapshot = %v, %v, want nil and error", snapshot, err)
			}
			if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "private-sentinel") {
				t.Fatalf("error includes private input: %v", err)
			}
		})
	}
}

func TestCRTShSnapshotRejectsInvalidConfiguration(t *testing.T) {
	path := writeCRTShTestSnapshot(t, "[]")
	for _, domain := range []string{"", "org", "..example.org", "-a.example.org", "_a.example.org", "Example.ORG..",
		" example.org", "example.org\n", "K.example.org", "*.example.org", "abc.123", "203.0.113.1.",
		"2001:db8::1", strings.Repeat("a", 64) + ".example.org"} {
		if snapshot, err := LoadCRTShSnapshot(path, domain); err == nil || snapshot != nil {
			t.Errorf("load for %q = %v, %v, want nil and error", domain, snapshot, err)
		}
	}
	for _, badPath := range []string{"", filepath.Dir(path), path + ".missing"} {
		if snapshot, err := LoadCRTShSnapshot(badPath, "example.org"); err == nil || snapshot != nil {
			t.Errorf("load from %q = %v, %v, want nil and error", badPath, snapshot, err)
		}
	}
}

func TestCRTShSnapshotBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report string
		valid  bool
	}{
		{"byte limit", "[]" + strings.Repeat(" ", maxCRTShSnapshotBytes-2), true},
		{"one byte over", "[]" + strings.Repeat(" ", maxCRTShSnapshotBytes-1), false},
		{"identity limit", `[{"name_value":"` + strings.Repeat(`a.example.org\n`, maxCRTShIdentities-1) + `a.example.org"}]`, true},
		{"one identity over", `[{"name_value":"` + strings.Repeat(`a.example.org\n`, maxCRTShIdentities) + `a.example.org"}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot, err := LoadCRTShSnapshot(writeCRTShTestSnapshot(t, tc.report), "example.org")
			if tc.valid {
				if err != nil || snapshot == nil {
					t.Fatalf("snapshot = %v, %v, want valid snapshot", snapshot, err)
				}
			} else if err == nil || snapshot != nil {
				t.Fatalf("snapshot = %v, %v, want nil and error", snapshot, err)
			}
		})
	}
}
