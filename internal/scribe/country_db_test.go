package scribe

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const countryFixture = "testdata/maxmind-country/GeoIP2-Country-Test.mmdb"

func TestCountryDBLookup(t *testing.T) {
	data, err := os.ReadFile(countryFixture)
	if err != nil {
		t.Fatal(err)
	}
	const sha256Hex = "fc12d6470b35b70bd3e4534dd433d3e262a6c73f7682f85c344e832d4190f02b"
	if hash := fmt.Sprintf("%x", sha256.Sum256(data)); hash != sha256Hex {
		t.Fatalf("fixture SHA-256 = %s, want %s", hash, sha256Hex)
	}
	db, err := newCountryDB(countryFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for _, tc := range []struct {
		name, address, want string
	}{
		{"IPv4 country GB, registered US", "81.2.69.142", "GB"},
		{"IPv6 country SE, registered DE", "2001:220::", "SE"},
		{"mapped IPv4", "::ffff:81.2.69.142", "GB"},
		{"registered country RO only", "5.83.124.1", ""},
		{"IPv4 no record", "192.0.2.1", ""},
		{"IPv6 no record", "2001:db8::1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := db.lookup(netip.MustParseAddr(tc.address))
			if err != nil || got != tc.want {
				t.Fatalf("lookup(%q) = %q, %v, want %q, nil", tc.address, got, err, tc.want)
			}
		})
	}
}

func TestCountryDBDisabled(t *testing.T) {
	db, err := newCountryDB("")
	if db != nil || err != nil {
		t.Fatalf("newCountryDB(empty) = %v, %v", db, err)
	}
	if got, err := db.lookup(netip.MustParseAddr("81.2.69.142")); got != "" || err != nil {
		t.Fatalf("lookup on disabled database = %q, %v", got, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCountryDBFileValidation(t *testing.T) {
	dir := t.TempDir()
	oversized := filepath.Join(dir, "oversized.mmdb")
	file, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	err = file.Truncate(maxCountryDBSize + 1)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("make oversized file: truncate %v, close %v", err, closeErr)
	}

	for _, tc := range []struct {
		name, path, wantError string
	}{
		{"missing", filepath.Join(dir, "missing.mmdb"), "read country database"},
		{"directory", dir, "regular file"},
		{"empty file", writeCountryTestFile(t, nil), "file size"},
		{"legacy file", writeCountryTestFile(t, []byte("legacy GeoIP data")), "parse country database"},
		{"oversized", oversized, "file size"},
		{"wrong edition", copyCountryFixtureWithEdition(t, "\x4bGeoIP2-City"), "expected a GeoIP2-Country"},
		{"wrong major version", copyCountryFixtureWith(t, "binary_format_major_version\xa1\x02", "binary_format_major_version\xa1\x01"), "MMDB v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := newCountryDB(tc.path)
			defer db.Close()
			if db != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("newCountryDB(%q) = %v, %v, want error containing %q", tc.path, db, err, tc.wantError)
			}
		})
	}
}

func TestCountryDBRejectsFIFO(t *testing.T) {
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo unavailable")
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if output, err := exec.Command(mkfifo, fifo).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v: %s", err, output)
	}
	db, err := newCountryDB(fifo)
	defer db.Close()
	if db != nil || err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("newCountryDB(fifo) = %v, %v", db, err)
	}
}

func TestCountryDBGeoLite2Country(t *testing.T) {
	path := copyCountryFixtureWithEdition(t, "\x50GeoLite2-Country")
	db, err := newCountryDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, err := db.lookup(netip.MustParseAddr("81.2.69.142")); got != "GB" || err != nil {
		t.Fatalf("lookup in GeoLite2-Country = %q, %v", got, err)
	}
}

func TestCountryDBMalformedCountry(t *testing.T) {
	for _, tc := range []struct {
		name, encodedCode, wantError string
	}{
		{"empty code", "\x40GB", "invalid country.iso_code"},
		{"lowercase", "\x42gB", "invalid country.iso_code"},
		{"non-ASCII", "\x42\xc3\x89", "invalid country.iso_code"},
		{"wrong type", "\x82GB", "read country.iso_code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := newCountryDB(copyCountryFixtureWith(t, "\x42GB", tc.encodedCode))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			got, err := db.lookup(netip.MustParseAddr("81.2.69.142"))
			if got != "" || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("lookup = %q, %v, want error containing %q", got, err, tc.wantError)
			}
		})
	}
}

func TestCountryDBConcurrentLookupAndClose(t *testing.T) {
	db, err := newCountryDB(countryFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ip := netip.MustParseAddr("81.2.69.142")
	var workers, firstLookups sync.WaitGroup
	workers.Add(16)
	firstLookups.Add(16)
	startClose := make(chan struct{})
	for range 16 {
		go func() {
			defer workers.Done()
			got, err := db.lookup(ip)
			if got != "GB" || err != nil {
				t.Errorf("lookup before close = %q, %v", got, err)
			}
			firstLookups.Done()

			<-startClose
			for range 16 {
				got, err := db.lookup(ip)
				if (err == nil && got != "GB") ||
					(err != nil && (got != "" || !strings.Contains(err.Error(), "closed"))) {
					t.Errorf("lookup during close = %q, %v", got, err)
				}
			}
		}()
	}
	firstLookups.Wait()
	close(startClose)
	if err := db.Close(); err != nil {
		t.Error(err)
	}
	workers.Wait()
	if got, err := db.lookup(ip); got != "" || err == nil {
		t.Fatalf("lookup after close = %q, %v", got, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func copyCountryFixtureWithEdition(t *testing.T, encodedEdition string) string {
	t.Helper()
	// Inline the language's string so its metadata pointer does not depend
	// on the offset that moves when the edition name changes length.
	return copyCountryFixtureWith(t,
		"Ilanguages\x01\x04\x20\x78", "Ilanguages\x01\x04\x42en",
		"\x4eGeoIP2-Country", encodedEdition,
	)
}

func copyCountryFixtureWith(t *testing.T, replacements ...string) string {
	t.Helper()
	data, err := os.ReadFile(countryFixture)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(replacements); i += 2 {
		old, replacement := replacements[i], replacements[i+1]
		if bytes.Count(data, []byte(old)) != 1 {
			t.Fatalf("expected one occurrence of %q in fixture", old)
		}
		data = bytes.Replace(data, []byte(old), []byte(replacement), 1)
	}
	return writeCountryTestFile(t, data)
}

func writeCountryTestFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.mmdb")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
