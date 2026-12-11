package scribe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

type testDNSSECKey struct {
	flags     uint16
	algorithm uint8
	rdata     []byte
	keyTag    uint16
	signer    crypto.Signer
}

func generateTestECDSAKey(t *testing.T, flags uint16, alg uint8) testDNSSECKey {
	t.Helper()
	var curve elliptic.Curve
	var coordLen int
	switch alg {
	case 13:
		curve = elliptic.P256()
		coordLen = 32
	case 14:
		curve = elliptic.P384()
		coordLen = 48
	default:
		t.Fatalf("unsupported test ECDSA alg %d", alg)
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 2*coordLen)
	priv.X.FillBytes(pub[:coordLen])
	priv.Y.FillBytes(pub[coordLen:])
	rdata := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(rdata[0:2], flags)
	rdata[2] = 3
	rdata[3] = alg
	copy(rdata[4:], pub)
	return testDNSSECKey{
		flags:     flags,
		algorithm: alg,
		rdata:     rdata,
		keyTag:    dnskeyKeyTag(rdata),
		signer:    priv,
	}
}

func generateTestEd25519Key(t *testing.T, flags uint16) testDNSSECKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rdata := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(rdata[0:2], flags)
	rdata[2] = 3
	rdata[3] = 15
	copy(rdata[4:], pub)
	return testDNSSECKey{
		flags:     flags,
		algorithm: 15,
		rdata:     rdata,
		keyTag:    dnskeyKeyTag(rdata),
		signer:    priv,
	}
}

func generateTestRSAKey(t *testing.T, flags uint16, alg uint8) testDNSSECKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	expBytes := []byte{0x01, 0x00, 0x01} // 65537
	if priv.E != 65537 {
		t.Fatalf("unexpected RSA exponent %d", priv.E)
	}
	modBytes := priv.N.Bytes()
	pub := make([]byte, 0, 1+len(expBytes)+len(modBytes))
	pub = append(pub, byte(len(expBytes)))
	pub = append(pub, expBytes...)
	pub = append(pub, modBytes...)
	rdata := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(rdata[0:2], flags)
	rdata[2] = 3
	rdata[3] = alg
	copy(rdata[4:], pub)
	return testDNSSECKey{
		flags:     flags,
		algorithm: alg,
		rdata:     rdata,
		keyTag:    dnskeyKeyTag(rdata),
		signer:    priv,
	}
}

func generateTestUnsupportedKey(t *testing.T, flags uint16, alg uint8) testDNSSECKey {
	t.Helper()
	pub := make([]byte, 57) // Ed448-sized placeholder
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	rdata := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(rdata[0:2], flags)
	rdata[2] = 3
	rdata[3] = alg
	copy(rdata[4:], pub)
	return testDNSSECKey{
		flags:     flags,
		algorithm: alg,
		rdata:     rdata,
		keyTag:    dnskeyKeyTag(rdata),
	}
}

func formatTestDS(t *testing.T, zoneName string, key testDNSSECKey, digestType uint8) string {
	t.Helper()
	zoneWire, err := canonicalWireName(zoneName)
	if err != nil {
		t.Fatal(err)
	}
	digest := computeDSDigest(zoneWire, key.rdata, digestType)
	if len(digest) == 0 {
		t.Fatalf("unsupported digest type %d", digestType)
	}
	return fmt.Sprintf("%d %d %d %s", key.keyTag, key.algorithm, digestType, hex.EncodeToString(digest))
}

func signTestRRset(
	t *testing.T,
	zoneName string,
	rrsetName string,
	rrType dnsmessage.Type,
	origTTL uint32,
	labels uint8,
	inception uint32,
	expiration uint32,
	key testDNSSECKey,
	canonicalRRset [][]byte,
) []byte {
	t.Helper()
	signerWire, err := canonicalWireName(zoneName)
	if err != nil {
		t.Fatal(err)
	}
	sigStub := parsedRRSIG{
		typeCovered:         rrType,
		algorithm:           key.algorithm,
		labels:              labels,
		origTTL:             origTTL,
		expiration:          expiration,
		inception:           inception,
		keyTag:              key.keyTag,
		signerName:          strings.ToLower(zoneName),
		canonicalSignerWire: signerWire,
	}
	sorted := canonicalizeRRsetRData(canonicalRRset)
	signedData, err := buildSignedData(strings.ToLower(rrsetName), countDNSLabels(strings.ToLower(rrsetName)), rrType, sorted, sigStub)
	if err != nil {
		t.Fatal(err)
	}

	var sigBytes []byte
	switch key.algorithm {
	case 8:
		sum := sha256.Sum256(signedData)
		sigBytes, err = rsa.SignPKCS1v15(rand.Reader, key.signer.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	case 10:
		sum := sha512.Sum512(signedData)
		sigBytes, err = rsa.SignPKCS1v15(rand.Reader, key.signer.(*rsa.PrivateKey), crypto.SHA512, sum[:])
	case 13:
		sum := sha256.Sum256(signedData)
		r, s, signErr := ecdsa.Sign(rand.Reader, key.signer.(*ecdsa.PrivateKey), sum[:])
		err = signErr
		if err == nil {
			sigBytes = make([]byte, 64)
			r.FillBytes(sigBytes[:32])
			s.FillBytes(sigBytes[32:])
		}
	case 14:
		sum := sha512.Sum384(signedData)
		r, s, signErr := ecdsa.Sign(rand.Reader, key.signer.(*ecdsa.PrivateKey), sum[:])
		err = signErr
		if err == nil {
			sigBytes = make([]byte, 96)
			r.FillBytes(sigBytes[:48])
			s.FillBytes(sigBytes[48:])
		}
	case 15:
		sigBytes = ed25519.Sign(key.signer.(ed25519.PrivateKey), signedData)
	default:
		sigBytes = make([]byte, 114) // Placeholder for unsupported algorithm test
		sigBytes[0] = 0xAA
	}
	if err != nil {
		t.Fatal(err)
	}

	rdata := make([]byte, 0, 18+len(signerWire)+len(sigBytes))
	var hdr [18]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(rrType))
	hdr[2] = key.algorithm
	hdr[3] = labels
	binary.BigEndian.PutUint32(hdr[4:8], origTTL)
	binary.BigEndian.PutUint32(hdr[8:12], expiration)
	binary.BigEndian.PutUint32(hdr[12:16], inception)
	binary.BigEndian.PutUint16(hdr[16:18], key.keyTag)
	rdata = append(rdata, hdr[:]...)
	rdata = append(rdata, signerWire...)
	rdata = append(rdata, sigBytes...)
	return rdata
}

func makeTestSOAResource(t *testing.T, owner string) (dnsmessage.Resource, []byte) {
	t.Helper()
	soa := &dnsmessage.SOAResource{
		NS:      mustDNSName(t, "NS1.Example.TEST."),
		MBox:    mustDNSName(t, "Hostmaster.Example.TEST."),
		Serial:  2026121101,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		MinTTL:  300,
	}
	nsWire, err := canonicalWireName("ns1.example.test")
	if err != nil {
		t.Fatal(err)
	}
	mboxWire, err := canonicalWireName("hostmaster.example.test")
	if err != nil {
		t.Fatal(err)
	}
	canon := make([]byte, len(nsWire)+len(mboxWire)+20)
	pos := copy(canon, nsWire)
	pos += copy(canon[pos:], mboxWire)
	binary.BigEndian.PutUint32(canon[pos:pos+4], soa.Serial)
	binary.BigEndian.PutUint32(canon[pos+4:pos+8], soa.Refresh)
	binary.BigEndian.PutUint32(canon[pos+8:pos+12], soa.Retry)
	binary.BigEndian.PutUint32(canon[pos+12:pos+16], soa.Expire)
	binary.BigEndian.PutUint32(canon[pos+16:pos+20], soa.MinTTL)

	res := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  mustDNSName(t, owner+"."),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   300,
		},
		Body: soa,
	}
	return res, canon
}

func withFrozenDNSClock(t *testing.T, now time.Time) {
	t.Helper()
	prev := dnsNowFunc
	dnsNowFunc = func() time.Time { return now.UTC() }
	t.Cleanup(func() { dnsNowFunc = prev })
}

func TestDNSDNSSECRRsetKSKZSKExpiredValidAndAlternate(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	withFrozenDNSClock(t, now)
	now32 := uint32(now.Unix())

	const zone = "example.test"
	ksk := generateTestECDSAKey(t, 257, 13)
	zsk1 := generateTestECDSAKey(t, 256, 13)
	zsk2 := generateTestEd25519Key(t, 256)
	dsAnchor := formatTestDS(t, zone, ksk, 2)

	dnskeyRDatas := [][]byte{ksk.rdata, zsk1.rdata, zsk2.rdata}
	dnskeyRRSIG := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, ksk, dnskeyRDatas)

	soaRes, soaCanon := makeTestSOAResource(t, zone)
	expiredSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-7200, now32-600, zsk1, [][]byte{soaCanon})
	validSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-3600, now32+86400, zsk2, [][]byte{soaCanon})

	buildReply := func(req dnsmessage.Message, soaSigs [][]byte) []byte {
		if req.Header.RecursionDesired {
			t.Error("dns.dnssec_rrset must set RD=0")
		}
		hasDO := false
		for _, add := range req.Additionals {
			if add.Header.Type == dnsmessage.TypeOPT && (add.Header.TTL&0x8000) != 0 {
				hasDO = true
			}
		}
		if !hasDO {
			t.Error("dns.dnssec_rrset must send EDNS0 DO=1")
		}
		var answers []dnsmessage.Resource
		switch req.Questions[0].Type {
		case dnsTypeDNSKEY:
			for _, kd := range dnskeyRDatas {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: kd},
				})
			}
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: dnskeyRRSIG},
			})
		case dnsmessage.TypeSOA:
			answers = append(answers, soaRes)
			for _, sig := range soaSigs {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: sig},
				})
			}
		}
		var optHdr dnsmessage.ResourceHeader
		_ = optHdr.SetEDNS0(4096, dnsmessage.RCodeSuccess, true)
		resp := dnsmessage.Message{
			Header:      dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
			Questions:   req.Questions,
			Answers:     answers,
			Additionals: []dnsmessage.Resource{{Header: optHdr, Body: &dnsmessage.OPTResource{}}},
		}
		wire, err := resp.Pack()
		if err != nil {
			t.Errorf("pack: %v", err)
			return nil
		}
		return wire
	}

	t.Run("expired SOA RRSIG establishes trust-anchored expiry over UDP", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			return buildReply(req, [][]byte{expiredSOASig})
		})
		target := sdk.Target{Host: "ns1.unresolvable.invalid", IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":                 "Example.TEST",
			"rrset_name":                "Example.TEST",
			"rrtype":                    "SOA",
			"trust_anchors":             []any{dsAnchor},
			"clock_uncertainty_seconds": int64(300),
		}}))
		if hits.Load() != 2 {
			t.Fatalf("queries = %d, want 2", hits.Load())
		}
		if res["validation_state"] != "expired" || res["trust_anchor_matched"] != true ||
			res["dnskey_validated"] != true || res["expired_signature_count"] != int64(1) ||
			res["valid_signature_count"] != int64(0) || res["verified_signature_count"] != int64(1) ||
			res["clock_sane"] != true || res["authoritative"] != true || res["rrset_complete"] != true ||
			res["observation_complete"] != true {
			t.Fatalf("unexpected expired result: %#v", res)
		}
	})

	t.Run("valid alternate Ed25519 signature alongside expired ECDSA signature yields valid_with_alternate", func(t *testing.T) {
		ip, port, hits := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			return buildReply(req, [][]byte{expiredSOASig, validSOASig})
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":                 zone,
			"rrtype":                    "SOA",
			"trust_anchors":             []any{dsAnchor},
			"clock_uncertainty_seconds": int64(300),
		}}))
		if hits.Load() != 2 {
			t.Fatalf("queries = %d, want 2", hits.Load())
		}
		if res["validation_state"] != "valid_with_alternate" || res["valid_alternate_present"] != true ||
			res["valid_signature_count"] != int64(1) || res["expired_signature_count"] != int64(1) {
			t.Fatalf("expected valid_with_alternate, got %#v", res)
		}
	})

	t.Run("clock uncertainty boundary yields clock_uncertain instead of expired", func(t *testing.T) {
		// Signature expired 600s ago; uncertainty is 600s so T_true could equal expiration.
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			return buildReply(req, [][]byte{expiredSOASig})
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":                 zone,
			"rrtype":                    "SOA",
			"trust_anchors":             []any{dsAnchor},
			"clock_uncertainty_seconds": int64(600),
		}}))
		if res["validation_state"] != "clock_uncertain" || res["clock_uncertain_signature_count"] != int64(1) ||
			res["expired_signature_count"] != int64(0) {
			t.Fatalf("expected clock_uncertain at boundary, got %#v", res)
		}
	})

	t.Run("corrupted expired signature does not trigger expired", func(t *testing.T) {
		corrupted := append([]byte(nil), expiredSOASig...)
		corrupted[len(corrupted)-1] ^= 0xFF
		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			return buildReply(req, [][]byte{corrupted})
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrtype":        "SOA",
			"trust_anchors": []any{dsAnchor},
		}}))
		if res["validation_state"] != "no_verified_trusted_signature" || res["verified_signature_count"] != int64(0) {
			t.Fatalf("corrupted signature must not verify as expired: %#v", res)
		}
	})
}

func TestDNSDNSSECRRsetAlgorithmsUnsupportedRevokedAndDNSKEYTarget(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	withFrozenDNSClock(t, now)
	now32 := uint32(now.Unix())
	const zone = "alg.test"

	t.Run("RSA-SHA256 + SHA-384 DS on DNSKEY target sends 1 query", func(t *testing.T) {
		csk := generateTestRSAKey(t, 257, 8)
		ds384 := formatTestDS(t, zone, csk, 4)
		dnskeyRDatas := [][]byte{csk.rdata}
		expiredKeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, csk, dnskeyRDatas)

		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: csk.rdata},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: expiredKeySig},
					},
				},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrtype":        "DNSKEY",
			"trust_anchors": []any{ds384},
		}}))
		if hits.Load() != 1 {
			t.Fatalf("DNSKEY target must send 1 query, got %d", hits.Load())
		}
		if res["validation_state"] != "expired" || res["expired_signature_count"] != int64(1) {
			t.Fatalf("unexpected DNSKEY expired result: %#v", res)
		}
	})

	t.Run("expired supported sig plus unsupported algorithm trusted ZSK sig yields unsupported_algorithm", func(t *testing.T) {
		ksk := generateTestECDSAKey(t, 257, 14) // P-384
		zskOld := generateTestECDSAKey(t, 256, 13)
		zskEd448 := generateTestUnsupportedKey(t, 256, 16) // Alg 16 Ed448 unsupported
		ds := formatTestDS(t, zone, ksk, 2)
		dnskeyRDatas := [][]byte{ksk.rdata, zskOld.rdata, zskEd448.rdata}
		dnskeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, ksk, dnskeyRDatas)

		aCanon := []byte{192, 0, 2, 10}
		expiredSig := signTestRRset(t, zone, "www."+zone, dnsmessage.TypeA, 300, 3, now32-7200, now32-1200, zskOld, [][]byte{aCanon})
		unsupSig := signTestRRset(t, zone, "www."+zone, dnsmessage.TypeA, 300, 3, now32-3600, now32+86400, zskEd448, [][]byte{aCanon})

		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var answers []dnsmessage.Resource
			if req.Questions[0].Type == dnsTypeDNSKEY {
				for _, kd := range dnskeyRDatas {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: kd},
					})
				}
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: dnskeySig},
				})
			} else {
				answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: expiredSig},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: unsupSig},
					},
				}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrset_name":    "www." + zone,
			"rrtype":        "A",
			"trust_anchors": []any{ds},
		}}))
		if res["validation_state"] != "unsupported_algorithm" || res["unsupported_algorithm_signature_count"] != int64(1) {
			t.Fatalf("expected unsupported_algorithm, got %#v", res)
		}
	})

	t.Run("revoked KSK (RFC 5011 bit 8) fails trust anchor match", func(t *testing.T) {
		revokedKSK := generateTestECDSAKey(t, 257|0x0080, 13)
		ds := formatTestDS(t, zone, revokedKSK, 2)
		sig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, revokedKSK, [][]byte{revokedKSK.rdata})
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: revokedKSK.rdata},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: sig},
					},
				},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrtype":        "SOA",
			"trust_anchors": []any{ds},
		}}))
		if hits.Load() != 1 || res["trust_anchor_matched"] != false || res["validation_state"] != "anchor_mismatch" {
			t.Fatalf("revoked key must not match anchor: hits=%d res=%#v", hits.Load(), res)
		}
	})

	t.Run("wildcard RRSIG label count verifies canonically", func(t *testing.T) {
		csk := generateTestEd25519Key(t, 257)
		ds := formatTestDS(t, zone, csk, 2)
		dnskeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, csk, [][]byte{csk.rdata})
		aCanon := []byte{198, 51, 100, 7}
		// Labels = 2 for "wild.alg.test" means signed owner is "*.alg.test".
		wildExpiredSig := signTestRRset(t, zone, "wild."+zone, dnsmessage.TypeA, 300, 2, now32-7200, now32-900, csk, [][]byte{aCanon})

		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var answers []dnsmessage.Resource
			if req.Questions[0].Type == dnsTypeDNSKEY {
				answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: csk.rdata},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: dnskeySig},
					},
				}
			} else {
				answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120},
						Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 120},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: wildExpiredSig},
					},
				}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrset_name":    "wild." + zone,
			"rrtype":        "A",
			"trust_anchors": []any{ds},
		}}))
		if res["validation_state"] != "expired" || res["verified_signature_count"] != int64(1) {
			t.Fatalf("wildcard RRSIG failed canonical verification: %#v", res)
		}
	})

	t.Run("forged and invalid options rejected with zero wire hits", func(t *testing.T) {
		var hits atomic.Int32
		ip, port, _ := startLoopbackUDPDNS(t, func(_ dnsmessage.Message, _ []byte) []byte {
			hits.Add(1)
			return nil
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		validDS := "12345 13 2 " + strings.Repeat("a", 64)
		for _, opts := range []map[string]any{
			{"zone_name": "example.test", "rrtype": "SOA", "trust_anchors": []any{validDS}, "observed_at_unix": int64(1999999999)},
			{"zone_name": "example.test", "rrtype": "SOA", "trust_anchors": []any{validDS}, "dnskey": "forged"},
			{"zone_name": "example.test", "rrset_name": "other.test", "rrtype": "SOA", "trust_anchors": []any{validDS}},
			{"zone_name": "example.test", "rrtype": "AXFR", "trust_anchors": []any{validDS}},
			{"zone_name": "example.test", "rrtype": "ANY", "trust_anchors": []any{validDS}},
			{"zone_name": "example.test", "rrtype": "SOA", "trust_anchors": []any{"12345 13 1 " + strings.Repeat("a", 40)}},
			{"zone_name": "example.test", "rrtype": "SOA", "trust_anchors": []any{validDS}, "clock_uncertainty_seconds": int64(-1)},
			{"zone_name": "example.test", "rrtype": "SOA", "trust_anchors": []any{validDS}, "clock_uncertainty_seconds": int64(86401)},
			{"zone_name": "127.0.0.1", "rrtype": "SOA", "trust_anchors": []any{validDS}},
		} {
			if _, err := DNSDNSSECRRset(context.Background(), target, []any{opts}); err == nil {
				t.Errorf("accepted invalid options %#v", opts)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 wire hits on rejected options, got %d", hits.Load())
		}
	})

	t.Run("not-yet-valid, inverted window, RFC1982 wrap, BADVERS, rollover anchor, and canonical multi-RR sort", func(t *testing.T) {
		// RFC 1982 32-bit wrap-around check.
		diff, ok := rfc1982Diff(0x00000400, 0xFFFFFF00)
		if !ok || diff != 0x500 {
			t.Fatalf("rfc1982Diff wrap = (%d, %v), want (1280, true)", diff, ok)
		}
		if _, ok := rfc1982Diff(0x80000000, 0); ok {
			t.Fatal("rfc1982Diff must reject ambiguous half-space 0x80000000")
		}

		// Multi-record canonical sort (reverse wire order) + dual-anchor KSK rollover + not-yet-valid.
		kskOld := generateTestECDSAKey(t, 257, 13)
		kskNew := generateTestEd25519Key(t, 257)
		zsk := generateTestRSAKey(t, 256, 10) // RSA-SHA512
		dsOld := formatTestDS(t, zone, kskOld, 2)
		dsNew := formatTestDS(t, zone, kskNew, 2)

		dnskeyRDatas := [][]byte{kskNew.rdata, zsk.rdata}
		dnskeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskNew, dnskeyRDatas)

		a1 := []byte{192, 0, 2, 10}
		a2 := []byte{192, 0, 2, 20}
		notYetValidSig := signTestRRset(t, zone, "multi."+zone, dnsmessage.TypeA, 300, 3, now32+1800, now32+86400, zsk, [][]byte{a1, a2})

		ip, port, _ := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var answers []dnsmessage.Resource
			if req.Questions[0].Type == dnsTypeDNSKEY {
				for _, kd := range dnskeyRDatas {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: kd},
					})
				}
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: dnskeySig},
				})
			} else {
				// Deliberately return A records in reverse canonical order.
				answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: notYetValidSig},
					},
				}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "udp", State: "open"}
		res := responseMap(t)(DNSDNSSECRRset(context.Background(), target, []any{map[string]any{
			"zone_name":     zone,
			"rrset_name":    "multi." + zone,
			"rrtype":        "A",
			"trust_anchors": []any{dsOld, dsNew},
		}}))
		if res["validation_state"] != "not_yet_valid" || res["not_yet_valid_signature_count"] != int64(1) ||
			res["record_count"] != int64(2) || res["trust_anchor_matched"] != true {
			t.Fatalf("expected not_yet_valid on rollover+multi-RR, got %#v", res)
		}

		// EDNS0 BADVERS extended RCode check.
		ip2, port2, hits2 := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var optHdr dnsmessage.ResourceHeader
			_ = optHdr.SetEDNS0(4096, dnsmessage.RCode(16), true)
			resp := dnsmessage.Message{
				Header:      dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions:   req.Questions,
				Additionals: []dnsmessage.Resource{{Header: optHdr, Body: &dnsmessage.OPTResource{}}},
			}
			wire, _ := resp.Pack()
			return wire
		})
		target2 := sdk.Target{Host: ip2, IP: ip2, Port: port2, Protocol: "udp", State: "open"}
		res2 := responseMap(t)(DNSDNSSECRRset(context.Background(), target2, []any{map[string]any{
			"zone_name":     zone,
			"rrtype":        "SOA",
			"trust_anchors": []any{dsNew},
		}}))
		if hits2.Load() != 1 || res2["rcode"] != "BADVERS" || res2["validation_state"] != "dnskey_non_noerror" {
			t.Fatalf("expected BADVERS incomplete, got hits=%d res=%#v", hits2.Load(), res2)
		}

		// Expired RRSIG(DNSKEY) on non-DNSKEY query stops after 1 query with dnskey_not_validated.
		expiredKeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, kskNew, dnskeyRDatas)
		ip3, port3, hits3 := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			var answers []dnsmessage.Resource
			for _, kd := range dnskeyRDatas {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: kd},
				})
			}
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: expiredKeySig},
			})
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   answers,
			}
			wire, _ := resp.Pack()
			return wire
		})
		target3 := sdk.Target{Host: ip3, IP: ip3, Port: port3, Protocol: "udp", State: "open"}
		res3 := responseMap(t)(DNSDNSSECRRset(context.Background(), target3, []any{map[string]any{
			"zone_name":     zone,
			"rrtype":        "SOA",
			"trust_anchors": []any{dsNew},
		}}))
		if hits3.Load() != 1 || res3["dnskey_validated"] != false ||
			res3["dnskey_validation_state"] != "expired" || res3["validation_state"] != "dnskey_not_validated" {
			t.Fatalf("expected dnskey_not_validated in 1 query, got hits=%d res=%#v", hits3.Load(), res3)
		}
	})
}
