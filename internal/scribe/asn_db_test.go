package scribe

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const asnFixture = "testdata/maxmind-asn/GeoLite2-ASN-Test.mmdb"

func TestASNDBLookup(t *testing.T) {
	data, err := os.ReadFile(asnFixture)
	if err != nil {
		t.Fatal(err)
	}
	const digest = "a0f9e8614ad582ba1af3eeb18ead666f73ad6e4cbd5280f80d5d4d95bbe6c3f1"
	if hash := fmt.Sprintf("%x", sha256.Sum256(data)); hash != digest {
		t.Fatalf("fixture SHA-256 = %s, want %s", hash, digest)
	}
	db, err := newASNDB(asnFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for _, tc := range []struct {
		address string
		want    uint32
	}{
		{"1.0.0.1", 15169},
		{"2001:1700::1", 6730},
		{"::ffff:1.0.0.1", 15169},
		{"192.0.2.1", 0},
		{"2001:db8::1", 0},
	} {
		t.Run(tc.address, func(t *testing.T) {
			if got, err := db.lookup(netip.MustParseAddr(tc.address)); got != tc.want || err != nil {
				t.Fatalf("lookup = %d, %v, want %d, nil", got, err, tc.want)
			}
		})
	}
}

func TestASNDBInvalidFile(t *testing.T) {
	dir := t.TempDir()
	oversized := filepath.Join(dir, "oversized.mmdb")
	file, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	err = file.Truncate(maxASNDBSize + 1)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("make oversized file: truncate %v, close %v", err, closeErr)
	}

	for _, tc := range []struct {
		name, path, wantError string
	}{
		{"missing", filepath.Join(dir, "missing.mmdb"), "read ASN database"},
		{"directory", dir, "regular file"},
		{"oversized", oversized, "file size"},
		{"invalid MMDB", writeASNTestFile(t, []byte("invalid mmdb")), "parse ASN database"},
		{"wrong edition", countryFixture, "expected a GeoLite2-ASN"},
		{"wrong major version", patchASNFixture(t, "binary_format_major_version\xa1\x02", "binary_format_major_version\xa1\x01"), "MMDB v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := newASNDB(tc.path)
			defer db.Close()
			if db != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("newASNDB = %v, %v, want error containing %q", db, err, tc.wantError)
			}
		})
	}
}

func TestASNDBAbsentOrInvalidField(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		wantError              bool
	}{
		{"missing field", asnField, "placeholder_field_number", false},
		{"string ASN", "\xc2\x3b\x41", "\x42\x31\x32", true},
		{"AS zero", "\xc2\x3b\x41", "\xc2\x00\x00", true},
		{"last 16-bit ASN", "\xc2\x3b\x41", "\xc2\xff\xff", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := newASNDB(patchASNFixture(t, tc.old, tc.replacement))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			got, err := db.lookup(netip.MustParseAddr("1.0.0.1"))
			if got != 0 || (err != nil) != tc.wantError {
				t.Fatalf("lookup = %d, %v, want no ASN (error = %t)", got, err, tc.wantError)
			}
		})
	}
}

func TestASNDBConcurrentLookupAndClose(t *testing.T) {
	db, err := newASNDB(asnFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ip := netip.MustParseAddr("1.0.0.1")
	var workers, ready sync.WaitGroup
	workers.Add(16)
	ready.Add(16)
	startClose := make(chan struct{})
	for range 16 {
		go func() {
			defer workers.Done()
			if got, err := db.lookup(ip); got != 15169 || err != nil {
				t.Errorf("lookup before close = %d, %v", got, err)
			}
			ready.Done()
			<-startClose
			for range 16 {
				got, err := db.lookup(ip)
				if (err == nil && got != 15169) ||
					(err != nil && (got != 0 || !strings.Contains(err.Error(), "closed"))) {
					t.Errorf("lookup during close = %d, %v", got, err)
				}
			}
		}()
	}
	ready.Wait()
	close(startClose)
	if err := db.Close(); err != nil {
		t.Error(err)
	}
	workers.Wait()
	if got, err := db.lookup(ip); got != 0 || err == nil {
		t.Fatalf("lookup after close = %d, %v", got, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func patchASNFixture(t *testing.T, old, replacement string) string {
	t.Helper()
	data, err := os.ReadFile(asnFixture)
	if err != nil {
		t.Fatal(err)
	}
	// A same-length replacement preserves the data section offsets.
	if len(old) != len(replacement) || bytes.Count(data, []byte(old)) != 1 {
		t.Fatalf("expected a unique, same-length replacement for %q", old)
	}
	return writeASNTestFile(t, bytes.Replace(data, []byte(old), []byte(replacement), 1))
}

func writeASNTestFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
