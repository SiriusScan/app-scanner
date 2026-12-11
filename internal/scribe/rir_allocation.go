package scribe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxRIRAllocationBytes   = 64 << 20
	maxRIRAllocationLine    = 16 << 10
	maxRIRAllocationRecords = 1_000_000
)

type rirAllocation struct {
	registry, snapshotDate string
	ipv4, ipv6             []rirRange
}

type rirRange struct {
	first, last netip.Addr // Inclusive, in a single address family.
	eligible    bool
}

// newRIRAllocation loads one publisher's raw delegated statistics snapshot.
// The operator supplies and authenticates the file.
func newRIRAllocation(path string) (*rirAllocation, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readLocalSnapshot(path, maxRIRAllocationBytes)
	if err != nil {
		return nil, err
	}
	return parseRIRAllocation(data)
}

// lookup returns the reporting registry and publication period's end date
// for an address matched by exactly one resource record with eligible status.
func (db *rirAllocation) lookup(ip netip.Addr) (registry, snapshotDate string) {
	if db == nil || !ip.IsValid() || ip.Zone() != "" {
		return "", ""
	}
	ip = ip.Unmap()
	ranges := db.ipv6
	if ip.Is4() {
		ranges = db.ipv4
	}
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].first.Compare(ip) > 0 })
	if i != 0 && ip.Compare(ranges[i-1].last) <= 0 {
		return db.registry, db.snapshotDate
	}
	return "", ""
}

func parseRIRAllocation(data []byte) (*rirAllocation, error) {
	if len(data) == 0 || len(data) > maxRIRAllocationBytes {
		return nil, errors.New("delegated statistics snapshot size is out of bounds")
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxRIRAllocationLine)
	var db rirAllocation
	var want, total int
	var extended bool
	var actual, summaries [3]int
	var summarized [3]bool
	lineNumber := 0
	invalid := func(message string) error {
		return fmt.Errorf("delegated statistics line %d: %s", lineNumber, message)
	}
	for scanner.Scan() {
		lineNumber++
		line := strings.Trim(scanner.Text(), " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.ContainsAny(line, "\x00\r#") {
			return nil, invalid("unexpected character")
		}
		fields := strings.SplitN(line, "|", 8)
		for i := range fields {
			fields[i] = strings.Trim(fields[i], " \t")
		}
		if db.registry == "" {
			if len(fields) != 7 || (fields[0] != "2" && fields[0] != "2.3") || !rirRegistry(fields[1]) {
				return nil, invalid("expected a single RIR version 2 or 2.3 header")
			}
			_, serialOK := rirUint(fields[2], 64)
			records, countOK := rirUint(fields[3], 32)
			end, endOK := rirDate(fields[5])
			if !serialOK || !countOK || records > maxRIRAllocationRecords || !endOK || !rirUTCOffset(fields[6]) {
				return nil, invalid("invalid version metadata")
			}
			if start := fields[4]; start != "" && start != "00000000" {
				if _, ok := rirDate(start); !ok || start > fields[5] {
					return nil, invalid("invalid start date")
				}
			}
			db.registry = strings.Clone(fields[1])
			db.snapshotDate = end.Format(time.DateOnly)
			want, extended = int(records), fields[0] == "2.3"
			continue
		}

		if len(fields) < 6 || fields[0] != db.registry {
			return nil, invalid("expected a record from the header registry")
		}
		var kind int
		switch fields[2] {
		case "asn":
			kind = 0
		case "ipv4":
			kind = 1
		case "ipv6":
			kind = 2
		default:
			return nil, invalid("unknown resource type")
		}
		if len(fields) == 6 && fields[5] == "summary" {
			count, ok := rirUint(fields[4], 32)
			if !ok || count > uint64(want) || total != 0 || summarized[kind] || fields[1] != "*" || fields[3] != "*" {
				return nil, invalid("invalid summary")
			}
			summaries[kind], summarized[kind] = int(count), true
			continue
		}

		total++
		actual[kind]++
		if len(fields) < 7 || total > want || !summarized[kind] || actual[kind] > summaries[kind] {
			return nil, invalid("unexpected resource record")
		}
		eligible := fields[6] == "allocated" || fields[6] == "assigned"
		if !eligible && fields[6] != "reserved" && fields[6] != "available" {
			return nil, invalid("unknown resource status")
		}
		if cc := fields[1]; cc != "" &&
			(len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z') {
			return nil, invalid("invalid resource country field")
		}
		if date := fields[5]; date != "00000000" && (eligible || date != "") {
			if _, ok := rirDate(date); !ok {
				return nil, invalid("invalid resource date")
			}
		}
		if extended && eligible && len(fields) != 8 {
			return nil, invalid("missing extended identifier field")
		}
		value, ok := rirUint(fields[4], 64)
		if !ok {
			return nil, invalid("invalid resource value")
		}
		if kind == 0 {
			start, ok := rirUint(fields[3], 32)
			if !ok || value == 0 || value > 1<<32-start {
				return nil, invalid("invalid ASN range")
			}
			continue
		}
		record, ok := rirAddressRange(fields[3], value, kind == 1, eligible)
		if !ok {
			return nil, invalid("invalid address range")
		}
		if kind == 1 {
			db.ipv4 = append(db.ipv4, record)
		} else {
			db.ipv6 = append(db.ipv6, record)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, invalid("unable to read line within snapshot limits")
	}
	if db.registry == "" || total != want || summaries != actual {
		return nil, errors.New("incomplete delegated statistics header or record counts")
	}
	db.ipv4 = rirEligibleRanges(db.ipv4)
	db.ipv6 = rirEligibleRanges(db.ipv6)
	return &db, nil
}

func rirRegistry(value string) bool {
	switch value {
	case "afrinic", "apnic", "arin", "lacnic", "ripencc":
		return true
	default:
		return false
	}
}

func rirDate(value string) (time.Time, bool) {
	date, err := time.Parse("20060102", value)
	return date, err == nil && date.Year() != 0
}

func rirUint(value string, bits int) (uint64, bool) {
	number, err := strconv.ParseUint(value, 10, bits)
	return number, err == nil
}

func rirUTCOffset(value string) bool {
	if value == "00000" { // AFRINIC uses unsigned zero.
		return true
	}
	if len(value) != 5 || (value[0] != '+' && value[0] != '-') {
		return false
	}
	hours, hoursOK := rirUint(value[1:3], 8)
	minutes, minutesOK := rirUint(value[3:5], 8)
	return hoursOK && minutesOK && hours < 24 && minutes < 60
}

func rirAddressRange(address string, value uint64, ipv4, eligible bool) (rirRange, bool) {
	first, err := netip.ParseAddr(address)
	if err != nil || first.Is4() != ipv4 || first.Is4In6() || first.Zone() != "" {
		return rirRange{}, false
	}
	if ipv4 {
		v4 := first.As4()
		start := uint64(binary.BigEndian.Uint32(v4[:]))
		if value == 0 || value > 1<<32-start {
			return rirRange{}, false
		}
		binary.BigEndian.PutUint32(v4[:], uint32(start+value-1))
		return rirRange{first, netip.AddrFrom4(v4), eligible}, true
	}
	if value > 128 || netip.PrefixFrom(first, int(value)).Masked().Addr() != first {
		return rirRange{}, false
	}
	v6 := first.As16()
	for bit := int(value); bit < 128; bit = (bit/8 + 1) * 8 {
		v6[bit/8] |= 0xff >> (bit % 8)
	}
	return rirRange{first, netip.AddrFrom16(v6), eligible}, true
}

// Sweep the start and one-past-end boundaries to retain only segments
// with one eligible record and no other records. An interval ending at the
// family maximum stays active until the final segment.
func rirEligibleRanges(ranges []rirRange) []rirRange {
	type boundary struct {
		address  netip.Addr
		change   int
		eligible bool
	}
	boundaries := make([]boundary, 0, 2*len(ranges))
	var familyEnd netip.Addr
	for _, record := range ranges {
		boundaries = append(boundaries, boundary{record.first, 1, record.eligible})
		if next := record.last.Next(); next.IsValid() {
			boundaries = append(boundaries, boundary{next, -1, record.eligible})
		} else {
			familyEnd = record.last
		}
	}
	slices.SortFunc(boundaries, func(a, b boundary) int { return a.address.Compare(b.address) })

	out := ranges[:0]
	var active, eligible int
	var first netip.Addr
	for i := 0; i < len(boundaries); {
		address := boundaries[i].address
		if active == 1 && eligible == 1 {
			out = append(out, rirRange{first, address.Prev(), true})
		}
		for i < len(boundaries) && boundaries[i].address == address {
			active += boundaries[i].change
			if boundaries[i].eligible {
				eligible += boundaries[i].change
			}
			i++
		}
		first = address
	}
	if active == 1 && eligible == 1 {
		out = append(out, rirRange{first, familyEnd, true})
	}
	return slices.Clip(out)
}
