package scribe

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country editions fit comfortably within 64 MiB. Bound the startup snapshot
// before allocating it, including when the operator replaces the file.
const maxCountryDBSize = 64 << 20

type countryDB struct {
	*mmdbSnapshot
}

func newCountryDB(path string) (*countryDB, error) {
	snapshot, err := openMMDBSnapshot(path, "country", maxCountryDBSize, "GeoIP2-Country", "GeoLite2-Country")
	if snapshot == nil {
		return nil, err
	}
	return &countryDB{snapshot}, nil
}

type mmdbSnapshot struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
	kind   string
}

func openMMDBSnapshot(path, kind string, maxSize int64, editions ...string) (*mmdbSnapshot, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readLocalSnapshot(path, maxSize)
	if err != nil {
		return nil, fmt.Errorf("read %s database: %w", kind, err)
	}

	reader, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s database: %w", kind, err)
	}
	metadata := reader.Metadata
	if metadata.BinaryFormatMajorVersion != 2 ||
		!slices.Contains(editions, metadata.DatabaseType) ||
		(metadata.IPVersion != 4 && metadata.IPVersion != 6) ||
		(metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32) {
		_ = reader.Close()
		return nil, fmt.Errorf("expected a %s MMDB v2 database", strings.Join(editions, " or "))
	}
	return &mmdbSnapshot{reader: reader, kind: kind}, nil
}

// lookup returns an empty country for an unconfigured database, an uncovered
// address, or a record without country.iso_code.
func (db *countryDB) lookup(ip netip.Addr) (string, error) {
	if db == nil {
		return "", nil
	}
	var code *string
	if err := db.decodePath(ip, &code, "country.iso_code", "country", "iso_code"); err != nil {
		return "", err
	}
	if code == nil {
		return "", nil
	}
	value := *code
	if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
		return "", errors.New("invalid country.iso_code in country database")
	}
	return value, nil
}

func (db *countryDB) Close() error {
	if db == nil {
		return nil
	}
	return db.mmdbSnapshot.Close()
}

func (db *mmdbSnapshot) decodePath(ip netip.Addr, dest any, field string, path ...any) error {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.reader == nil {
		return fmt.Errorf("%s database is closed", db.kind)
	}
	if !ip.IsValid() {
		return errors.New("invalid IP address")
	}
	ip = ip.Unmap()
	if ip.Is6() && db.reader.Metadata.IPVersion == 4 {
		return nil
	}
	if err := db.reader.Lookup(ip).DecodePath(dest, path...); err != nil {
		return fmt.Errorf("read %s: %w", field, err)
	}
	return nil
}

func (db *mmdbSnapshot) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.reader == nil {
		return nil
	}
	err := db.reader.Close()
	db.reader = nil
	return err
}
