package scribe

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country editions fit comfortably within 64 MiB. Bound the startup snapshot
// before allocating it, including when the operator replaces the file.
const maxCountryDBSize = 64 << 20

type countryDB struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
}

func newCountryDB(path string) (*countryDB, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readCountryDB(path)
	if err != nil {
		return nil, fmt.Errorf("read country database: %w", err)
	}

	reader, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parse country database: %w", err)
	}
	metadata := reader.Metadata
	if metadata.BinaryFormatMajorVersion != 2 ||
		(metadata.DatabaseType != "GeoIP2-Country" && metadata.DatabaseType != "GeoLite2-Country") ||
		(metadata.IPVersion != 4 && metadata.IPVersion != 6) ||
		(metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32) {
		_ = reader.Close()
		return nil, errors.New("expected a GeoIP2-Country or GeoLite2-Country MMDB v2 database")
	}
	return &countryDB{reader: reader}, nil
}

func readCountryDB(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	// Avoid blocking if the pathname becomes a FIFO between stat and open.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	size := info.Size()
	if size <= 0 || size > maxCountryDBSize {
		return nil, fmt.Errorf("file size must be between 1 byte and %d MiB", maxCountryDBSize>>20)
	}

	data := make([]byte, size)
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, err
	}
	var extra [1]byte
	if _, err := io.ReadFull(file, extra[:]); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("file grew while reading")
	}
	return data, nil
}

// lookup returns an empty country for an unconfigured database, an uncovered
// address, or a record without country.iso_code.
func (db *countryDB) lookup(ip netip.Addr) (string, error) {
	if db == nil {
		return "", nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.reader == nil {
		return "", errors.New("country database is closed")
	}
	if !ip.IsValid() {
		return "", errors.New("invalid IP address")
	}
	ip = ip.Unmap()
	if ip.Is6() && db.reader.Metadata.IPVersion == 4 {
		return "", nil
	}

	var code *string
	if err := db.reader.Lookup(ip).DecodePath(&code, "country", "iso_code"); err != nil {
		return "", fmt.Errorf("read country.iso_code: %w", err)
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
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.reader == nil {
		return nil
	}
	err := db.reader.Close()
	db.reader = nil
	return err
}
