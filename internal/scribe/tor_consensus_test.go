package scribe

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tor-generated Chutney consensus used by Stem's real consensus and
// certificate-validation tests, copied byte for byte.
// https://github.com/torproject/stem/blob/d5012a1039f05c69ebe832723ce96ecbe8f79fe1/test/unit/descriptor/data/cached-consensus
// SHA256 0e96c138ad5d8bc10ff5e2a403c36ce14f3bffc0d72b9cb94e4fb2faca8b4bcb
const torChutneyConsensus = "network-status-version 3\n" +
	"vote-status consensus\n" +
	"consensus-method 26\n" +
	"valid-after 2017-05-25 04:46:30\n" +
	"fresh-until 2017-05-25 04:46:40\n" +
	"valid-until 2017-05-25 04:46:50\n" +
	"voting-delay 2 2\n" +
	"client-versions \n" +
	"server-versions \n" +
	"known-flags Authority Exit Fast Guard HSDir NoEdConsensus Running Stable V2Dir Valid\n" +
	"recommended-client-protocols Cons=1-2 Desc=1-2 DirCache=1 HSDir=1 HSIntro=3 HSRend=1 Link=4 LinkAuth=1 Microdesc=1-2 Relay=2\n" +
	"recommended-relay-protocols Cons=1-2 Desc=1-2 DirCache=1 HSDir=1 HSIntro=3 HSRend=1 Link=4 LinkAuth=1 Microdesc=1-2 Relay=2\n" +
	"required-client-protocols Cons=1-2 Desc=1-2 DirCache=1 HSDir=1 HSIntro=3 HSRend=1 Link=4 LinkAuth=1 Microdesc=1-2 Relay=2\n" +
	"required-relay-protocols Cons=1 Desc=1 DirCache=1 HSDir=1 HSIntro=3 HSRend=1 Link=3-4 LinkAuth=1 Microdesc=1 Relay=1-2\n" +
	"dir-source test001a 596CD48D61FDA4E868F4AA10FF559917BE3B1A35 127.0.0.1 127.0.0.1 7001 5001\n" +
	"contact auth1@test.test\n" +
	"vote-digest 2E7177224BBA39B505F7608FF376C07884CF926F\n" +
	"dir-source test000a BCB380A633592C218757BEE11E630511A485658A 127.0.0.1 127.0.0.1 7000 5000\n" +
	"contact auth0@test.test\n" +
	"vote-digest 5DD41617166FFB82882A117EEFDA0353A2794DC5\n" +
	"r test002r NIIl+DyFR5ay3WNk5lyxibM71pY UzQp+EE8G0YCKtNlZVy+3h5tv0Q 2017-05-25 04:46:11 127.0.0.1 5002 7002\n" +
	"s Exit Fast Guard HSDir Running Stable V2Dir Valid\n" +
	"v Tor 0.3.0.7\n" +
	"pr Cons=1-2 Desc=1-2 DirCache=1 HSDir=1-2 HSIntro=3-4 HSRend=1-2 Link=1-4 LinkAuth=1,3 Microdesc=1-2 Relay=1-2\n" +
	"w Bandwidth=0 Unmeasured=1\n" +
	"p accept 1-65535\n" +
	"r test001a qgzRpIKSW809FnL4tntRtWgOiwo x8yR5mi/DBbLg46qwGQ96Dno+nc 2017-05-25 04:46:12 127.0.0.1 5001 7001\n" +
	"s Authority Exit Fast Guard HSDir Running V2Dir Valid\n" +
	"v Tor 0.3.0.7\n" +
	"pr Cons=1-2 Desc=1-2 DirCache=1 HSDir=1-2 HSIntro=3-4 HSRend=1-2 Link=1-4 LinkAuth=1,3 Microdesc=1-2 Relay=1-2\n" +
	"w Bandwidth=0 Unmeasured=1\n" +
	"p reject 1-65535\n" +
	"r test000a 3nJC+LvtNmx6kw23x1WE90pyIj4 Hg3NyPqDZoRQN8hVI5Vi6B+pofw 2017-05-25 04:46:12 127.0.0.1 5000 7000\n" +
	"s Authority Exit Fast Guard HSDir Running Stable V2Dir Valid\n" +
	"v Tor 0.3.0.7\n" +
	"pr Cons=1-2 Desc=1-2 DirCache=1 HSDir=1-2 HSIntro=3-4 HSRend=1-2 Link=1-4 LinkAuth=1,3 Microdesc=1-2 Relay=1-2\n" +
	"w Bandwidth=0 Unmeasured=1\n" +
	"p reject 1-65535\n" +
	"directory-footer\n" +
	"bandwidth-weights Wbd=3333 Wbe=0 Wbg=0 Wbm=10000 Wdb=10000 Web=10000 Wed=3333 Wee=10000 Weg=3333 Wem=10000 Wgb=10000 Wgd=3333 Wgg=10000 Wgm=10000 Wmb=10000 Wmd=3333 Wme=0 Wmg=0 Wmm=10000\n" +
	"directory-signature 596CD48D61FDA4E868F4AA10FF559917BE3B1A35 9FBF54D6A62364320308A615BF4CF6B27B254FAD\n" +
	"-----BEGIN SIGNATURE-----\n" +
	"Ho0rLojfLHs9cSPFxe6znuGuFU8BvRr6gnH1gULTjUZO0NSQvo5N628KFeAsq+pT\n" +
	"ElieQeV6UfwnYN1U2tomhBYv3+/p1xBxYS5oTDAITxLUYvH4pLYz09VutwFlFFtU\n" +
	"r/satajuOMST0M3wCCBC4Ru5o5FSklwJTPJ/tWRXDCEHv/N5ZUUkpnNdn+7tFSZ9\n" +
	"eFrPxPcQvB05BESo7C4/+ZnZVO/wduObSYu04eWwTEog2gkSWmsztKoXpx1QGrtG\n" +
	"sNL22Ws9ySGDO/ykFFyxkcuyB5A8oPyedR7DrJUfCUYyB8o+XLNwODkCFxlmtFOj\n" +
	"ci356fosgLiM1sVqCUkNdA==\n" +
	"-----END SIGNATURE-----\n" +
	"directory-signature BCB380A633592C218757BEE11E630511A485658A 9CA027E05B0CE1500D90DA13FFDA8EDDCD40A734\n" +
	"-----BEGIN SIGNATURE-----\n" +
	"uiAt8Ir27pYFX5fNKiVZDoa6ELVEtg/E3YeYHAnlSSRzpacLMMTN/HhF//Zvv8Zj\n" +
	"FKT95v77xKvE6b8s7JjB3ep6coiW4tkLqjDiONG6iDRKBmy6D+RZgf1NMxl3gWaZ\n" +
	"ShINORJMW9nglnBbysP7egPiX49w1igVZQLM1C2ppphK6uO5EGcK6nDJF4LVDJ7B\n" +
	"Fvt2yhY+gsiG3oSrhsP0snQnFfvEeUFO/r2gRVJ1FoMXUttaOCtmj268xS08eZ0m\n" +
	"MS+u6gHEM1dYkwpA+LzE9G4akPRhvRjMDaF0RMuLQ7pY5v44uE5OX5n/GKWRgzVZ\n" +
	"DH+ubl6BuqpQxYQXaHZ5iw==\n" +
	"-----END SIGNATURE-----\n"

func TestTorConsensusMembership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cached-consensus")
	if err := os.WriteFile(path, []byte(torChutneyConsensus), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := newTorConsensus(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.addresses) != 1 {
		t.Fatal("the three distinct relays should yield one deduplicated primary address")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	validAfter := time.Date(2017, 5, 25, 4, 46, 30, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		ip         string
		offset     time.Duration
		listed, ok bool
	}{
		{"listed at valid-after", "127.0.0.1", 0, true, true},
		{"absent IPv4", "192.0.2.1", time.Second, false, true},
		{"still valid at fresh-until", "127.0.0.1", 10 * time.Second, true, true},
		{"still valid just before valid-until", "127.0.0.1", 20*time.Second - time.Nanosecond, true, true},
		{"not yet valid", "127.0.0.1", -time.Nanosecond, false, false},
		{"expired positive", "127.0.0.1", 20 * time.Second, false, false},
		{"expired negative", "192.0.2.1", 20 * time.Second, false, false},
		{"IPv6", "2001:db8::1", 0, false, false},
		{"mapped IPv4", "::ffff:127.0.0.1", 0, false, false},
		{"invalid IP", "", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, _ := netip.ParseAddr(tc.ip)
			listed, ok := snapshot.lookup(ip, validAfter.Add(tc.offset))
			if listed != tc.listed || ok != tc.ok {
				t.Fatalf("lookup = (%t, %t), want (%t, %t)", listed, ok, tc.listed, tc.ok)
			}
		})
	}
}

func TestTorConsensusStructuralVariants(t *testing.T) {
	document := strings.Replace(torChutneyConsensus, "network-status-version 3\n", "network-status-version 3 ns\n", 1)
	document = strings.Replace(document, "s Exit", "a 192.0.2.7:5002\na [2001:db8::7]:5002\ns Exit", 1)
	snapshot, err := parseTorConsensus(document)
	if err != nil {
		t.Fatal(err)
	}
	listed, ok := snapshot.lookup(netip.MustParseAddr("192.0.2.7"), snapshot.validAfter)
	if listed || !ok {
		t.Fatalf("auxiliary address lookup = (%t, %t), want (false, true)", listed, ok)
	}

	start := strings.Index(document, "\nr ")
	end := strings.Index(document, "\ndirectory-footer")
	empty, err := parseTorConsensus(document[:start] + document[end:])
	if err != nil {
		t.Fatal(err)
	}
	listed, ok = empty.lookup(netip.MustParseAddr("127.0.0.1"), empty.validAfter)
	if listed || !ok {
		t.Fatalf("complete zero-relay snapshot lookup = (%t, %t), want (false, true)", listed, ok)
	}
}

func TestTorConsensusRejectsMalformedSnapshots(t *testing.T) {
	changed := func(old, next string) string { return strings.Replace(torChutneyConsensus, old, next, 1) }
	routerStart := strings.Index(torChutneyConsensus, "\nr ")
	nextRouter := routerStart + 1 + strings.Index(torChutneyConsensus[routerStart+1:], "\nr ")
	for _, tc := range []struct{ name, document string }{
		{"empty", ""},
		{"wrong flavor", changed("network-status-version 3", "network-status-version 3 microdesc")},
		{"vote", changed("vote-status consensus", "vote-status vote")},
		{"missing timestamp", changed("valid-until 2017-05-25 04:46:50\n", "")},
		{"invalid timestamp", changed("2017-05-25 04:46:50", "2017-02-30 04:46:50")},
		{"invalid window", changed("04:46:50", "04:46:40")},
		{"duplicate timestamp", changed("vote-status consensus\n", "vote-status consensus\nvalid-after 2017-05-25 04:46:30\n")},
		{"missing required preamble", changed("voting-delay 2 2\n", "")},
		{"missing authority contact", changed("contact auth1@test.test\n", "")},
		{"improper primary address", changed("127.0.0.1 5002 7002", "127.00.0.1 5002 7002")},
		{"IPv6 primary address", changed("127.0.0.1 5002 7002", "2001:db8::1 5002 7002")},
		{"improper relay port", changed("127.0.0.1 5002 7002", "127.0.0.1 65536 7002")},
		{"unterminated router section", torChutneyConsensus[:nextRouter+1]},
		{"duplicate router status", torChutneyConsensus[:nextRouter] + torChutneyConsensus[routerStart:]},
		{"missing router status flags", changed("s Exit Fast Guard HSDir Running Stable V2Dir Valid\n", "")},
		{"missing footer", changed("directory-footer\n", "")},
		{"missing signatures", strings.Split(torChutneyConsensus, "\ndirectory-signature ")[0] + "\n"},
		{"invalid signature encoding", changed("ElieQeV6", "!lieQeV6")},
		{"truncated signature", strings.TrimSuffix(torChutneyConsensus, "-----END SIGNATURE-----\n")},
		{"unterminated final line", strings.TrimSuffix(torChutneyConsensus, "\n")},
		{"trailing data", torChutneyConsensus + "extra\n"},
		{"oversized opaque line", changed("client-versions ", "client-versions "+strings.Repeat("x", maxTorConsensusLine))},
		{"invalid opaque line", changed("s Exit", "a \x00\ns Exit")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot, err := parseTorConsensus(tc.document)
			if err == nil || snapshot != nil {
				t.Fatalf("expected malformed snapshot to be rejected, got %v", err)
			}
		})
	}
}

func TestTorConsensusUnavailableSnapshot(t *testing.T) {
	dir := t.TempDir()
	snapshot, err := newTorConsensus("")
	if snapshot != nil || err != nil {
		t.Fatalf("unconfigured snapshot = %v, %v", snapshot, err)
	}
	if listed, ok := snapshot.lookup(netip.MustParseAddr("192.0.2.1"), time.Now()); listed || ok {
		t.Fatal("unconfigured snapshot yielded an observation")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(dir, "oversized")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxTorConsensusBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "missing"), empty, oversized} {
		if snapshot, err := newTorConsensus(path); err == nil || snapshot != nil {
			t.Fatalf("expected %s to be rejected", filepath.Base(path))
		}
	}
}
