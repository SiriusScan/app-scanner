package scribe

import (
	"errors"
	"math"
	"net/netip"
)

// ASN editions carry a larger prefix table than Country editions. Leave room
// for it to grow while keeping the startup snapshot bounded.
const maxASNDBSize = 128 << 20

const asnField = "autonomous_system_number"

type asnDB struct {
	*mmdbSnapshot
}

func newASNDB(path string) (*asnDB, error) {
	snapshot, err := openMMDBSnapshot(path, "ASN", maxASNDBSize, "GeoLite2-ASN")
	if snapshot == nil {
		return nil, err
	}
	return &asnDB{snapshot}, nil
}

// lookup returns zero when no ASN attribution is available.
func (db *asnDB) lookup(ip netip.Addr) (uint32, error) {
	if db == nil {
		return 0, nil
	}
	var number *uint32
	if err := db.decodePath(ip, &number, asnField, asnField); err != nil {
		return 0, err
	}
	if number == nil {
		return 0, nil
	}
	// Exclude AS 0 and the reserved Last ASNs (RFC 7607 and RFC 7300).
	if *number == 0 || *number == math.MaxUint16 || *number == math.MaxUint32 {
		return 0, errors.New("invalid autonomous_system_number in ASN database")
	}
	return *number, nil
}

func (db *asnDB) Close() error {
	if db == nil {
		return nil
	}
	return db.mmdbSnapshot.Close()
}
