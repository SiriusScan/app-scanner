package scribe

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

// CapTLSWireProbe is the registered capability name for raw TLS/SSL wire probing.
const CapTLSWireProbe = "tls.wire_probe"

const (
	tlsWireDefaultTimeout = 5 * time.Second
	tlsWireMaxReadBytes   = 32 << 10 // 32 KiB total read cap per probe
	tlsWireMaxRecordBytes = 18432    // RFC 5246 max record length (16384 + 2048)

	tlsWireContentChangeCipherSpec = 20
	tlsWireContentAlert            = 21
	tlsWireContentHandshake        = 22
	tlsWireContentApplicationData  = 23

	tlsWireHandshakeClientHello       = 0x01
	tlsWireHandshakeServerHello       = 0x02
	tlsWireHandshakeServerKeyExchange = 0x0c
	tlsWireHandshakeServerHelloDone   = 0x0e

	tlsWireSSL2MsgError       = 0x00
	tlsWireSSL2MsgClientHello = 0x01
	tlsWireSSL2MsgServerHello = 0x04

	tlsWireExtServerName        = 0x0000
	tlsWireExtSupportedGroups   = 0x000a
	tlsWireExtECPointFormats    = 0x000b
	tlsWireExtSignatureAlgs     = 0x000d
	tlsWireExtSupportedVersions = 0x002b
	tlsWireExtKeyShare          = 0x0033
	tlsWireExtRenegotiationInfo = 0xff01
)

type tlsWireCipherInfo struct {
	name     string
	isCBC    bool
	is64Bit  bool
	isRC4    bool
	isMedium bool
	isNull   bool
	isAnon   bool
	isExport bool
	usesDHE  bool
}

type tlsWireProfileSpec struct {
	isSSL2        bool
	recordVersion uint16
	helloVersion  uint16
	ciphers       []uint16
	compressions  []byte
	includeExts   bool
	includeSigAlg bool
	includeEC     bool
	includeTLS13  bool
}

type tlsWireResult struct {
	accepted                 bool
	alertReceived            bool
	alertLevel               int64
	alertDescription         int64
	protocolVersion          string
	protocolCode             int64
	cipherSuiteID            int64
	cipherSuiteName          string
	isCBC                    bool
	is64BitBlock             bool
	isRC4                    bool
	isMedium                 bool
	isNullEncryption         bool
	isAnonymous              bool
	isExport                 bool
	compressionMethod        int64
	renegotiationInfoPresent bool
	dheModulusBits           int64
}

func (r tlsWireResult) toMap() map[string]any {
	return map[string]any{
		"accepted":                   r.accepted,
		"alert_received":             r.alertReceived,
		"alert_level":                r.alertLevel,
		"alert_description":          r.alertDescription,
		"protocol_version":           r.protocolVersion,
		"protocol_code":              r.protocolCode,
		"cipher_suite_id":            r.cipherSuiteID,
		"cipher_suite_name":          r.cipherSuiteName,
		"is_cbc":                     r.isCBC,
		"is_64bit_block":             r.is64BitBlock,
		"is_rc4":                     r.isRC4,
		"is_medium":                  r.isMedium,
		"is_null_encryption":         r.isNullEncryption,
		"is_anonymous":               r.isAnonymous,
		"is_export":                  r.isExport,
		"compression_method":         r.compressionMethod,
		"renegotiation_info_present": r.renegotiationInfoPresent,
		"dhe_modulus_bits":           r.dheModulusBits,
	}
}

var tlsWireSSL2CipherSpecs = [][3]byte{
	{0x01, 0x00, 0x80}, // SSL2_CK_RC4_128_WITH_MD5
	{0x02, 0x00, 0x80}, // SSL2_CK_RC4_128_EXPORT40_WITH_MD5
	{0x03, 0x00, 0x80}, // SSL2_CK_RC2_128_CBC_WITH_MD5
	{0x04, 0x00, 0x80}, // SSL2_CK_RC2_128_CBC_EXPORT40_WITH_MD5
	{0x05, 0x00, 0x80}, // SSL2_CK_IDEA_128_CBC_WITH_MD5
	{0x06, 0x00, 0x40}, // SSL2_CK_DES_64_CBC_WITH_MD5
	{0x07, 0x00, 0xc0}, // SSL2_CK_DES_192_EDE3_CBC_WITH_MD5
	{0x08, 0x00, 0x80}, // SSL2_CK_RC4_64_WITH_MD5
	{0x00, 0x00, 0x00}, // SSL2_CK_NULL_WITH_MD5
}

var tlsWireSSL2Ciphers = map[uint32]tlsWireCipherInfo{
	0x010080: {name: "SSL2_CK_RC4_128_WITH_MD5", isRC4: true},
	0x020080: {name: "SSL2_CK_RC4_128_EXPORT40_WITH_MD5", isRC4: true, isExport: true},
	0x030080: {name: "SSL2_CK_RC2_128_CBC_WITH_MD5", isCBC: true, is64Bit: true},
	0x040080: {name: "SSL2_CK_RC2_128_CBC_EXPORT40_WITH_MD5", isCBC: true, is64Bit: true, isExport: true},
	0x050080: {name: "SSL2_CK_IDEA_128_CBC_WITH_MD5", isCBC: true, is64Bit: true},
	0x060040: {name: "SSL2_CK_DES_64_CBC_WITH_MD5", isCBC: true, is64Bit: true},
	0x0700c0: {name: "SSL2_CK_DES_192_EDE3_CBC_WITH_MD5", isCBC: true, is64Bit: true, isMedium: true},
	0x080080: {name: "SSL2_CK_RC4_64_WITH_MD5", isRC4: true, isMedium: true},
	0x000000: {name: "SSL2_CK_NULL_WITH_MD5", isNull: true},
}

var tlsWireTLSCiphers = map[uint16]tlsWireCipherInfo{
	// NULL encryption
	0x0001: {name: "TLS_RSA_WITH_NULL_MD5", isNull: true},
	0x0002: {name: "TLS_RSA_WITH_NULL_SHA", isNull: true},
	0x003b: {name: "TLS_RSA_WITH_NULL_SHA256", isNull: true},
	0xc001: {name: "TLS_ECDH_ECDSA_WITH_NULL_SHA", isNull: true},
	0xc006: {name: "TLS_ECDHE_ECDSA_WITH_NULL_SHA", isNull: true},
	0xc00b: {name: "TLS_ECDH_RSA_WITH_NULL_SHA", isNull: true},
	0xc010: {name: "TLS_ECDHE_RSA_WITH_NULL_SHA", isNull: true},

	// Export 40/56-bit
	0x0003: {name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", isRC4: true, isExport: true},
	0x0006: {name: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", isCBC: true, is64Bit: true, isExport: true},
	0x0008: {name: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", isCBC: true, is64Bit: true, isExport: true},
	0x0011: {name: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", isCBC: true, is64Bit: true, isExport: true, usesDHE: true},
	0x0014: {name: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", isCBC: true, is64Bit: true, isExport: true, usesDHE: true},
	0x0017: {name: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", isRC4: true, isAnon: true, isExport: true, usesDHE: true},
	0x0019: {name: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", isCBC: true, is64Bit: true, isAnon: true, isExport: true, usesDHE: true},
	0x0060: {name: "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5", isRC4: true, isExport: true},
	0x0061: {name: "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5", isCBC: true, is64Bit: true, isExport: true},
	0x0062: {name: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true, isExport: true},
	0x0063: {name: "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true, isExport: true, usesDHE: true},
	0x0064: {name: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", isRC4: true, isExport: true},
	0x0065: {name: "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA", isRC4: true, isExport: true, usesDHE: true},

	// RC4
	0x0004: {name: "TLS_RSA_WITH_RC4_128_MD5", isRC4: true},
	0x0005: {name: "TLS_RSA_WITH_RC4_128_SHA", isRC4: true},
	0x008a: {name: "TLS_PSK_WITH_RC4_128_SHA", isRC4: true},
	0xc002: {name: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", isRC4: true},
	0xc007: {name: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", isRC4: true},
	0xc00c: {name: "TLS_ECDH_RSA_WITH_RC4_128_SHA", isRC4: true},
	0xc011: {name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", isRC4: true},

	// 64-bit block (IDEA, DES, 3DES) and SEED-CBC
	0x0007: {name: "TLS_RSA_WITH_IDEA_CBC_SHA", isCBC: true, is64Bit: true},
	0x0009: {name: "TLS_RSA_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true},
	0x0012: {name: "TLS_DHE_DSS_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true, usesDHE: true},
	0x0015: {name: "TLS_DHE_RSA_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true, usesDHE: true},
	0x000a: {name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0x0013: {name: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true, usesDHE: true},
	0x0016: {name: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true, usesDHE: true},
	0x008b: {name: "TLS_PSK_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0xc003: {name: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0xc008: {name: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0xc00d: {name: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0xc012: {name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true},
	0x0096: {name: "TLS_RSA_WITH_SEED_CBC_SHA", isCBC: true},
	0x0099: {name: "TLS_DHE_DSS_WITH_SEED_CBC_SHA", isCBC: true, usesDHE: true},
	0x009a: {name: "TLS_DHE_RSA_WITH_SEED_CBC_SHA", isCBC: true, usesDHE: true},

	// Anonymous DH / ECDH
	0x0018: {name: "TLS_DH_anon_WITH_RC4_128_MD5", isRC4: true, isAnon: true, usesDHE: true},
	0x001a: {name: "TLS_DH_anon_WITH_DES_CBC_SHA", isCBC: true, is64Bit: true, isAnon: true, usesDHE: true},
	0x001b: {name: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true, isAnon: true, usesDHE: true},
	0x0034: {name: "TLS_DH_anon_WITH_AES_128_CBC_SHA", isCBC: true, isAnon: true, usesDHE: true},
	0x003a: {name: "TLS_DH_anon_WITH_AES_256_CBC_SHA", isCBC: true, isAnon: true, usesDHE: true},
	0x006c: {name: "TLS_DH_anon_WITH_AES_128_CBC_SHA256", isCBC: true, isAnon: true, usesDHE: true},
	0x006d: {name: "TLS_DH_anon_WITH_AES_256_CBC_SHA256", isCBC: true, isAnon: true, usesDHE: true},
	0x00a6: {name: "TLS_DH_anon_WITH_AES_128_GCM_SHA256", isAnon: true, usesDHE: true},
	0x00a7: {name: "TLS_DH_anon_WITH_AES_256_GCM_SHA384", isAnon: true, usesDHE: true},
	0xc015: {name: "TLS_ECDH_anon_WITH_NULL_SHA", isNull: true, isAnon: true},
	0xc016: {name: "TLS_ECDH_anon_WITH_RC4_128_SHA", isRC4: true, isAnon: true},
	0xc017: {name: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", isCBC: true, is64Bit: true, isMedium: true, isAnon: true},
	0xc018: {name: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", isCBC: true, isAnon: true},
	0xc019: {name: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", isCBC: true, isAnon: true},

	// AES-CBC (RSA / DHE / ECDHE)
	0x002f: {name: "TLS_RSA_WITH_AES_128_CBC_SHA", isCBC: true},
	0x0032: {name: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", isCBC: true, usesDHE: true},
	0x0033: {name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", isCBC: true, usesDHE: true},
	0x0035: {name: "TLS_RSA_WITH_AES_256_CBC_SHA", isCBC: true},
	0x0038: {name: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", isCBC: true, usesDHE: true},
	0x0039: {name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", isCBC: true, usesDHE: true},
	0x003c: {name: "TLS_RSA_WITH_AES_128_CBC_SHA256", isCBC: true},
	0x003d: {name: "TLS_RSA_WITH_AES_256_CBC_SHA256", isCBC: true},
	0x0040: {name: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", isCBC: true, usesDHE: true},
	0x0067: {name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", isCBC: true, usesDHE: true},
	0x006a: {name: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", isCBC: true, usesDHE: true},
	0x006b: {name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", isCBC: true, usesDHE: true},
	0xc009: {name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", isCBC: true},
	0xc00a: {name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", isCBC: true},
	0xc013: {name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", isCBC: true},
	0xc014: {name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", isCBC: true},
	0xc023: {name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", isCBC: true},
	0xc024: {name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", isCBC: true},
	0xc027: {name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", isCBC: true},
	0xc028: {name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", isCBC: true},

	// TLS 1.2 AEAD
	0x009c: {name: "TLS_RSA_WITH_AES_128_GCM_SHA256"},
	0x009d: {name: "TLS_RSA_WITH_AES_256_GCM_SHA384"},
	0x009e: {name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", usesDHE: true},
	0x009f: {name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", usesDHE: true},
	0x00a2: {name: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", usesDHE: true},
	0x00a3: {name: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", usesDHE: true},
	0xc02b: {name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
	0xc02c: {name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
	0xc02f: {name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
	0xc030: {name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
	0xcca8: {name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
	0xcca9: {name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"},
	0xccaa: {name: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", usesDHE: true},

	// TLS 1.3 AEAD
	0x1301: {name: "TLS_AES_128_GCM_SHA256"},
	0x1302: {name: "TLS_AES_256_GCM_SHA384"},
	0x1303: {name: "TLS_CHACHA20_POLY1305_SHA256"},
	0x1304: {name: "TLS_AES_128_CCM_SHA256"},
	0x1305: {name: "TLS_AES_128_CCM_8_SHA256"},
}

var tlsWireProfiles = map[string]tlsWireProfileSpec{
	"ssl2": {
		isSSL2: true,
	},
	"ssl3": {
		recordVersion: 0x0300,
		helloVersion:  0x0300,
		ciphers: []uint16{
			0x002f, 0x0035, 0x0033, 0x0039, 0x000a, 0x0016,
			0x0005, 0x0004, 0x0009, 0x0015, 0x0007, 0x00ff,
		},
		compressions: []byte{0x00},
	},
	"ssl3_cbc": {
		recordVersion: 0x0300,
		helloVersion:  0x0300,
		ciphers: []uint16{
			0x002f, 0x0035, 0x0033, 0x0039, 0x0032, 0x0038,
			0x000a, 0x0016, 0x0013, 0x0009, 0x0015, 0x0007, 0x00ff,
		},
		compressions: []byte{0x00},
	},
	"tls_64bit_block": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0xc012, 0xc008, 0x0016, 0x0013, 0x000a,
			0x0015, 0x0012, 0x0009, 0x0007,
			0x0096, 0x009a, 0x0099,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_rc4": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0xc011, 0xc007, 0x0005, 0x0004, 0xc00c, 0xc002, 0x008a,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_medium": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0xc012, 0xc008, 0x0016, 0x0013, 0x000a, 0xc00d, 0xc003, 0x008b,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_null": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0x003b, 0x0002, 0x0001, 0xc010, 0xc006, 0xc00b, 0xc001,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_anon": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0x00a6, 0x00a7, 0x006c, 0x006d, 0x0034, 0x003a,
			0x001b, 0x0018, 0x001a,
			0xc019, 0xc018, 0xc017, 0xc016, 0xc015,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_export": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0x0003, 0x0006, 0x0008, 0x0011, 0x0014, 0x0017, 0x0019,
			0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
	},
	"tls_dhe": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0x009e, 0x009f, 0xccaa, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016,
			0x00a2, 0x00a3, 0x0040, 0x006a, 0x0032, 0x0038, 0x0013,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
	},
	"tls_compression": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9,
			0x009e, 0x009f, 0x009c, 0x009d,
			0xc013, 0xc014, 0xc009, 0xc00a,
			0x0033, 0x0039, 0x002f, 0x0035, 0x000a,
		},
		compressions:  []byte{0x01, 0x00}, // DEFLATE, NULL
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
	},
	"tls_modern": {
		recordVersion: 0x0301,
		helloVersion:  0x0303,
		ciphers: []uint16{
			0x1301, 0x1302, 0x1303,
			0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9,
			0x009e, 0x009f, 0xccaa, 0x009c, 0x009d,
		},
		compressions:  []byte{0x00},
		includeExts:   true,
		includeSigAlg: true,
		includeEC:     true,
		includeTLS13:  true,
	},
	"tls_legacy": {
		recordVersion: 0x0301,
		helloVersion:  0x0302,
		ciphers: []uint16{
			0xc013, 0xc014, 0xc009, 0xc00a,
			0x0033, 0x0039, 0x002f, 0x0035,
			0xc012, 0x0016, 0x000a, 0xc011, 0x0005,
		},
		compressions: []byte{0x00},
		includeExts:  true,
		includeEC:    true,
	},
}

// TLSWireProbe implements the "tls.wire_probe" capability for defensive TLS/SSL
// protocol posture inspection over a bounded raw TCP connection.
func TLSWireProbe(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("tls.wire_probe context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("tls.wire_probe requires an explicit TCP endpoint with nonzero port")
	}

	profileName, spec, sni, err := tlsWireParseArgs(args, target)
	if err != nil {
		return nil, err
	}

	var hello []byte
	if spec.isSSL2 {
		hello, err = tlsWireBuildSSL2ClientHello()
	} else {
		hello, err = tlsWireBuildTLSClientHello(spec, sni)
	}
	if err != nil {
		return nil, fmt.Errorf("tls.wire_probe build %s ClientHello: %w", profileName, err)
	}

	probeCtx, cancel := context.WithTimeout(ctx, tlsWireDefaultTimeout)
	defer cancel()

	dialHost := target.Host
	if target.IP != "" {
		dialHost = target.IP
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(int(target.Port)))
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tls.wire_probe dial %s: %w", addr, err)
	}
	defer conn.Close()

	stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stop()

	if deadline, ok := probeCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("tls.wire_probe set deadline: %w", err)
		}
	}

	if err := tlsWireWriteAll(conn, hello); err != nil {
		if ctxErr := probeCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("tls.wire_probe write ClientHello: %w", err)
	}

	reader := &tlsWireLimitedReader{r: conn, remaining: tlsWireMaxReadBytes}
	var res tlsWireResult
	if spec.isSSL2 {
		res, err = tlsWireReadSSL2Response(reader)
	} else {
		res, err = tlsWireReadTLSResponse(reader)
	}
	if err != nil {
		if ctxErr := probeCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return res.toMap(), nil
}

func tlsWireParseArgs(args []any, target sdk.Target) (string, tlsWireProfileSpec, string, error) {
	if len(args) != 1 {
		return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe requires an options table argument")
	}
	opts, ok := args[0].(map[string]any)
	if !ok || opts == nil {
		return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe options must be a table")
	}
	rawProfile, ok := opts["profile"]
	if !ok {
		return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe requires opts.profile")
	}
	profileName, ok := rawProfile.(string)
	if !ok || profileName == "" {
		return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe opts.profile must be a non-empty string")
	}
	spec, allowed := tlsWireProfiles[profileName]
	if !allowed {
		return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe unsupported profile %q", profileName)
	}

	var sni string
	if rawSNI, hasSNI := opts["sni"]; hasSNI && rawSNI != nil {
		sniStr, ok := rawSNI.(string)
		if !ok {
			return "", tlsWireProfileSpec{}, "", fmt.Errorf("tls.wire_probe opts.sni must be a string")
		}
		if sniStr != "" {
			validated, err := tlsWireValidateSNI(sniStr)
			if err != nil {
				return "", tlsWireProfileSpec{}, "", err
			}
			sni = validated
		}
	} else if target.Host != "" && net.ParseIP(target.Host) == nil {
		if validated, err := tlsWireValidateSNI(target.Host); err == nil {
			sni = validated
		}
	}

	return profileName, spec, sni, nil
}

func tlsWireValidateSNI(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", fmt.Errorf("tls.wire_probe opts.sni length must be 1..253")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return "", fmt.Errorf("tls.wire_probe opts.sni must contain non-control ASCII characters")
		}
	}
	if net.ParseIP(raw) != nil {
		// RFC 6066 forbids IP literals in SNI; omit SNI rather than failing caller.
		return "", nil
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") {
		return "", fmt.Errorf("tls.wire_probe opts.sni must be a valid ASCII hostname")
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("tls.wire_probe opts.sni contains invalid hostname label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("tls.wire_probe opts.sni label must not start or end with hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return "", fmt.Errorf("tls.wire_probe opts.sni contains invalid hostname character")
			}
		}
	}
	return trimmed, nil
}

func tlsWireWriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

type tlsWireLimitedReader struct {
	r         io.Reader
	remaining int
	totalRead int
	capped    bool
}

func (l *tlsWireLimitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		l.capped = true
		return 0, io.EOF
	}
	if len(p) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= n
	l.totalRead += n
	return n, err
}

func tlsWireBuildSSL2ClientHello() ([]byte, error) {
	const challengeLen = 16
	cipherSpecsLen := len(tlsWireSSL2CipherSpecs) * 3
	// msg_type(1) + ver(2) + cipher_specs_len(2) + session_id_len(2) + challenge_len(2) + cipher_specs + challenge
	payloadLen := 9 + cipherSpecsLen + challengeLen
	buf := make([]byte, 2+payloadLen)

	buf[0] = 0x80 | byte((payloadLen>>8)&0x7f)
	buf[1] = byte(payloadLen & 0xff)
	buf[2] = tlsWireSSL2MsgClientHello
	binary.BigEndian.PutUint16(buf[3:5], 0x0002)
	binary.BigEndian.PutUint16(buf[5:7], uint16(cipherSpecsLen))
	binary.BigEndian.PutUint16(buf[7:9], 0)
	binary.BigEndian.PutUint16(buf[9:11], challengeLen)

	pos := 11
	for _, spec := range tlsWireSSL2CipherSpecs {
		buf[pos] = spec[0]
		buf[pos+1] = spec[1]
		buf[pos+2] = spec[2]
		pos += 3
	}
	if _, err := rand.Read(buf[pos : pos+challengeLen]); err != nil {
		return nil, err
	}
	return buf, nil
}

func tlsWireBuildTLSClientHello(spec tlsWireProfileSpec, sni string) ([]byte, error) {
	var randomBytes [32]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return nil, err
	}

	var sessionID []byte
	if spec.includeTLS13 {
		sessionID = make([]byte, 32)
		if _, err := rand.Read(sessionID); err != nil {
			return nil, err
		}
	}

	var exts []byte
	if spec.includeExts {
		if sni != "" {
			exts = tlsWireAppendSNIExtension(exts, sni)
		}
		// Empty renegotiation_info extension (RFC 5746)
		exts = tlsWireAppendExtension(exts, tlsWireExtRenegotiationInfo, []byte{0x00})

		if spec.includeEC {
			// ec_point_formats: uncompressed (0)
			exts = tlsWireAppendExtension(exts, tlsWireExtECPointFormats, []byte{0x01, 0x00})
			// supported_groups: x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018)
			groups := []byte{
				0x00, 0x06,
				0x00, 0x1d,
				0x00, 0x17,
				0x00, 0x18,
			}
			exts = tlsWireAppendExtension(exts, tlsWireExtSupportedGroups, groups)
		}

		if spec.includeSigAlg {
			sigAlgs := []uint16{
				0x0403, // ecdsa_secp256r1_sha256
				0x0503, // ecdsa_secp384r1_sha384
				0x0804, // rsa_pss_rsae_sha256
				0x0805, // rsa_pss_rsae_sha384
				0x0806, // rsa_pss_rsae_sha512
				0x0401, // rsa_pkcs1_sha256
				0x0501, // rsa_pkcs1_sha384
				0x0601, // rsa_pkcs1_sha512
				0x0201, // rsa_pkcs1_sha1
				0x0203, // ecdsa_sha1
				0x0402, // dsa_sha256
				0x0202, // dsa_sha1
			}
			sigData := make([]byte, 2+len(sigAlgs)*2)
			binary.BigEndian.PutUint16(sigData[0:2], uint16(len(sigAlgs)*2))
			for i, alg := range sigAlgs {
				binary.BigEndian.PutUint16(sigData[2+i*2:4+i*2], alg)
			}
			exts = tlsWireAppendExtension(exts, tlsWireExtSignatureAlgs, sigData)
		}

		if spec.includeTLS13 {
			// supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303)
			exts = tlsWireAppendExtension(exts, tlsWireExtSupportedVersions, []byte{
				0x04, 0x03, 0x04, 0x03, 0x03,
			})
			keyShareExt, err := tlsWireBuildKeyShareExtension()
			if err != nil {
				return nil, err
			}
			exts = tlsWireAppendExtension(exts, tlsWireExtKeyShare, keyShareExt)
		}
	}

	// Build ClientHello body.
	bodyCap := 2 + 32 + 1 + len(sessionID) + 2 + len(spec.ciphers)*2 + 1 + len(spec.compressions)
	if len(exts) > 0 {
		bodyCap += 2 + len(exts)
	}
	body := make([]byte, 0, bodyCap)
	body = binary.BigEndian.AppendUint16(body, spec.helloVersion)
	body = append(body, randomBytes[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(spec.ciphers)*2))
	for _, cs := range spec.ciphers {
		body = binary.BigEndian.AppendUint16(body, cs)
	}
	body = append(body, byte(len(spec.compressions)))
	body = append(body, spec.compressions...)
	if len(exts) > 0 {
		body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
		body = append(body, exts...)
	}

	// Wrap in Handshake header (4 bytes) and TLS Record header (5 bytes).
	hsLen := len(body)
	recLen := 4 + hsLen
	out := make([]byte, 5+recLen)
	out[0] = tlsWireContentHandshake
	binary.BigEndian.PutUint16(out[1:3], spec.recordVersion)
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = tlsWireHandshakeClientHello
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	copy(out[9:], body)
	return out, nil
}

func tlsWireAppendExtension(dst []byte, extType uint16, data []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func tlsWireAppendSNIExtension(dst []byte, host string) []byte {
	nameLen := len(host)
	listLen := 1 + 2 + nameLen
	data := make([]byte, 2+listLen)
	binary.BigEndian.PutUint16(data[0:2], uint16(listLen))
	data[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(data[3:5], uint16(nameLen))
	copy(data[5:], host)
	return tlsWireAppendExtension(dst, tlsWireExtServerName, data)
}

func tlsWireBuildKeyShareExtension() ([]byte, error) {
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	p256Key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xPub := x25519Key.PublicKey().Bytes()
	pPub := p256Key.PublicKey().Bytes()

	entriesLen := (2 + 2 + len(xPub)) + (2 + 2 + len(pPub))
	out := make([]byte, 0, 2+entriesLen)
	out = binary.BigEndian.AppendUint16(out, uint16(entriesLen))
	out = binary.BigEndian.AppendUint16(out, 0x001d) // x25519
	out = binary.BigEndian.AppendUint16(out, uint16(len(xPub)))
	out = append(out, xPub...)
	out = binary.BigEndian.AppendUint16(out, 0x0017) // secp256r1
	out = binary.BigEndian.AppendUint16(out, uint16(len(pPub)))
	out = append(out, pPub...)
	return out, nil
}

func tlsWireReadSSL2Response(r *tlsWireLimitedReader) (tlsWireResult, error) {
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if n == 0 && tlsWireIsConnClosed(err) {
			return tlsWireResult{accepted: false}, nil
		}
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe read SSLv2 header: %w", err)
	}

	// Many modern TLS servers reject SSLv2 ClientHello with a TLS Alert record.
	if hdr[0] == tlsWireContentAlert && hdr[1] == 0x03 {
		var rest [3]byte
		if _, err := io.ReadFull(r, rest[:]); err != nil {
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe read TLS alert header: %w", err)
		}
		recLen := int(binary.BigEndian.Uint16(rest[1:3]))
		if recLen < 2 || recLen > tlsWireMaxRecordBytes {
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe invalid TLS alert length %d", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe read TLS alert payload: %w", err)
		}
		return tlsWireResult{
			accepted:         false,
			alertReceived:    true,
			alertLevel:       int64(payload[0]),
			alertDescription: int64(payload[1]),
		}, nil
	}

	// If a server replies with a TLS Handshake record to an SSLv2-only ClientHello,
	// SSLv2 itself was not accepted.
	if hdr[0] == tlsWireContentHandshake && hdr[1] == 0x03 {
		return tlsWireResult{accepted: false}, nil
	}

	// SSLv2 2-byte record header must have high bit (0x80) set.
	if hdr[0]&0x80 == 0 {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe received non-SSL/TLS response (first byte 0x%02x)", hdr[0])
	}

	recLen := (int(hdr[0]&0x7f) << 8) | int(hdr[1])
	if recLen == 0 {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe received empty SSLv2 record")
	}

	readLen := recLen
	if readLen > r.remaining {
		readLen = r.remaining
	}
	payload := make([]byte, readLen)
	got, err := io.ReadFull(r, payload)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe read SSLv2 payload: %w", err)
	}
	payload = payload[:got]
	if len(payload) == 0 {
		return tlsWireResult{accepted: false}, nil
	}

	if payload[0] == tlsWireSSL2MsgError {
		return tlsWireResult{accepted: false}, nil
	}
	if payload[0] != tlsWireSSL2MsgServerHello {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe unexpected SSLv2 message type 0x%02x", payload[0])
	}
	if len(payload) < 11 {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe truncated SSLv2 ServerHello (%d bytes)", len(payload))
	}

	serverVer := binary.BigEndian.Uint16(payload[3:5])
	certLen := int(binary.BigEndian.Uint16(payload[5:7]))
	cipherSpecsLen := int(binary.BigEndian.Uint16(payload[7:9]))
	connIDLen := int(binary.BigEndian.Uint16(payload[9:11]))

	if serverVer != 0x0002 || cipherSpecsLen < 3 || cipherSpecsLen%3 != 0 {
		return tlsWireResult{accepted: false}, nil
	}
	if 11+certLen+cipherSpecsLen+connIDLen > recLen {
		return tlsWireResult{}, fmt.Errorf("tls.wire_probe malformed SSLv2 ServerHello lengths")
	}

	res := tlsWireResult{
		accepted:        true,
		protocolVersion: tlsWireVersionName(serverVer),
		protocolCode:    int64(serverVer),
	}

	cipherOffset := 11 + certLen
	if cipherOffset+3 <= len(payload) {
		cipherID := (uint32(payload[cipherOffset]) << 16) |
			(uint32(payload[cipherOffset+1]) << 8) |
			uint32(payload[cipherOffset+2])
		res.cipherSuiteID = int64(cipherID)
		info := tlsWireClassifySSL2Cipher(cipherID)
		tlsWireApplyCipherInfo(&res, info)
	}
	return res, nil
}

func tlsWireReadTLSResponse(r *tlsWireLimitedReader) (tlsWireResult, error) {
	var res tlsWireResult
	var hsBuf []byte
	var gotServerHello bool
	var negotiatedCipher uint16
	var negotiatedVersion uint16

	for {
		var hdr [5]byte
		n, err := io.ReadFull(r, hdr[:])
		if err != nil {
			if gotServerHello {
				return res, nil
			}
			if n == 0 && tlsWireIsConnClosed(err) {
				if res.alertReceived {
					return res, nil
				}
				return tlsWireResult{accepted: false}, nil
			}
			if n >= 1 && !tlsWireIsValidRecordPrefix(hdr[:n]) {
				return tlsWireResult{}, fmt.Errorf("tls.wire_probe received non-TLS response (first byte 0x%02x)", hdr[0])
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe read TLS record header: %w", err)
		}

		contentType := hdr[0]
		verMajor := hdr[1]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))

		if !tlsWireIsValidContentType(contentType) || verMajor != 0x03 {
			if gotServerHello {
				return res, nil
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe received non-TLS response (type=0x%02x ver=0x%02x%02x)", contentType, hdr[1], hdr[2])
		}
		if recLen > tlsWireMaxRecordBytes {
			if gotServerHello {
				return res, nil
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe TLS record length %d exceeds limit", recLen)
		}

		// Bound record read to remaining byte cap.
		toRead := recLen
		if toRead > r.remaining {
			if gotServerHello {
				// We already have ServerHello; cap reached while reading subsequent messages.
				return res, nil
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe TLS record exceeds 32 KiB read cap")
		}

		payload := make([]byte, toRead)
		if _, err := io.ReadFull(r, payload); err != nil {
			if gotServerHello && tlsWireIsConnClosed(err) {
				return res, nil
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe read TLS record payload: %w", err)
		}

		switch contentType {
		case tlsWireContentAlert:
			if len(payload) < 2 {
				if gotServerHello {
					return res, nil
				}
				return tlsWireResult{}, fmt.Errorf("tls.wire_probe truncated TLS alert (%d bytes)", len(payload))
			}
			level := payload[0]
			desc := payload[1]
			res.alertReceived = true
			res.alertLevel = int64(level)
			res.alertDescription = int64(desc)
			if level == 2 || gotServerHello {
				if !gotServerHello {
					res.accepted = false
				}
				return res, nil
			}
			// Warning alert (level == 1, e.g. unrecognized_name) may precede ServerHello.
			continue

		case tlsWireContentChangeCipherSpec, tlsWireContentApplicationData:
			if gotServerHello {
				return res, nil
			}
			return tlsWireResult{}, fmt.Errorf("tls.wire_probe unexpected TLS record type %d before ServerHello", contentType)

		case tlsWireContentHandshake:
			hsBuf = append(hsBuf, payload...)
			for len(hsBuf) >= 4 {
				hsType := hsBuf[0]
				hsLen := (int(hsBuf[1]) << 16) | (int(hsBuf[2]) << 8) | int(hsBuf[3])
				if hsLen > tlsWireMaxReadBytes {
					if gotServerHello {
						return res, nil
					}
					return tlsWireResult{}, fmt.Errorf("tls.wire_probe handshake message length %d exceeds cap", hsLen)
				}
				if len(hsBuf) < 4+hsLen {
					// Fragmented handshake message; read next TLS record.
					break
				}
				msg := hsBuf[4 : 4+hsLen]
				hsBuf = hsBuf[4+hsLen:]

				switch hsType {
				case tlsWireHandshakeServerHello:
					ver, cipherID, compMethod, renegPresent, parseErr := tlsWireParseServerHello(msg)
					if parseErr != nil {
						return tlsWireResult{}, parseErr
					}
					gotServerHello = true
					negotiatedVersion = ver
					negotiatedCipher = cipherID
					res.accepted = true
					res.protocolVersion = tlsWireVersionName(ver)
					res.protocolCode = int64(ver)
					res.cipherSuiteID = int64(cipherID)
					res.compressionMethod = int64(compMethod)
					res.renegotiationInfoPresent = renegPresent
					info := tlsWireClassifyTLSCipher(cipherID)
					tlsWireApplyCipherInfo(&res, info)

					// For TLS 1.3 or non-DHE suites, all fields are complete from ServerHello.
					if negotiatedVersion >= 0x0304 || !info.usesDHE {
						return res, nil
					}

				case tlsWireHandshakeServerKeyExchange:
					if gotServerHello && negotiatedVersion <= 0x0303 && tlsWireClassifyTLSCipher(negotiatedCipher).usesDHE {
						if modBits, ok := tlsWireParseDHEServerKeyExchange(msg); ok {
							res.dheModulusBits = int64(modBits)
							return res, nil
						}
					}

				case tlsWireHandshakeServerHelloDone:
					if gotServerHello {
						return res, nil
					}
					return tlsWireResult{}, fmt.Errorf("tls.wire_probe received ServerHelloDone before ServerHello")
				}
			}
		}
	}
}

func tlsWireParseServerHello(body []byte) (version uint16, cipherID uint16, compMethod byte, renegPresent bool, err error) {
	// server_version(2) + random(32) + session_id_len(1) + cipher_suite(2) + compression_method(1) = 38 bytes min.
	if len(body) < 38 {
		return 0, 0, 0, false, fmt.Errorf("tls.wire_probe truncated ServerHello (%d bytes)", len(body))
	}
	version = binary.BigEndian.Uint16(body[0:2])
	sessLen := int(body[34])
	if sessLen > 32 || 35+sessLen+3 > len(body) {
		return 0, 0, 0, false, fmt.Errorf("tls.wire_probe invalid ServerHello session_id length %d", sessLen)
	}
	pos := 35 + sessLen
	cipherID = binary.BigEndian.Uint16(body[pos : pos+2])
	compMethod = body[pos+2]
	pos += 3

	if pos < len(body) {
		if pos+2 > len(body) {
			return 0, 0, 0, false, fmt.Errorf("tls.wire_probe truncated ServerHello extensions length")
		}
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+extTotalLen > len(body) {
			return 0, 0, 0, false, fmt.Errorf("tls.wire_probe truncated ServerHello extensions")
		}
		extEnd := pos + extTotalLen
		for pos+4 <= extEnd {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				break
			}
			extData := body[pos : pos+extLen]
			pos += extLen
			switch extType {
			case tlsWireExtRenegotiationInfo:
				renegPresent = true
			case tlsWireExtSupportedVersions:
				if extLen == 2 {
					version = binary.BigEndian.Uint16(extData)
				}
			}
		}
	}

	return version, cipherID, compMethod, renegPresent, nil
}

// tlsWireParseDHEServerKeyExchange extracts the bit length of dh_p from
// RFC 5246 ServerDHParams: opaque dh_p<1..2^16-1>; dh_g<1..2^16-1>; dh_Ys<1..2^16-1>.
func tlsWireParseDHEServerKeyExchange(body []byte) (int, bool) {
	if len(body) < 2 {
		return 0, false
	}
	pLen := int(binary.BigEndian.Uint16(body[0:2]))
	if pLen == 0 || 2+pLen+2 > len(body) {
		return 0, false
	}
	dhP := body[2 : 2+pLen]
	off := 2 + pLen

	gLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if gLen == 0 || off+gLen+2 > len(body) {
		return 0, false
	}
	off += gLen

	ysLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if ysLen == 0 || off+ysLen > len(body) {
		return 0, false
	}

	return tlsWireBigEndianBitLen(dhP), true
}

func tlsWireBigEndianBitLen(b []byte) int {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return 0
	}
	return (len(b)-1)*8 + bits.Len8(b[0])
}

func tlsWireIsValidContentType(ct byte) bool {
	return ct >= tlsWireContentChangeCipherSpec && ct <= tlsWireContentApplicationData
}

func tlsWireIsValidRecordPrefix(prefix []byte) bool {
	if len(prefix) >= 1 && !tlsWireIsValidContentType(prefix[0]) {
		return false
	}
	if len(prefix) >= 2 && prefix[1] != 0x03 {
		return false
	}
	return true
}

func tlsWireIsConnClosed(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe")
}

func tlsWireVersionName(code uint16) string {
	switch code {
	case 0x0002:
		return "SSL 2.0"
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}

func tlsWireClassifySSL2Cipher(id uint32) tlsWireCipherInfo {
	if info, ok := tlsWireSSL2Ciphers[id]; ok {
		return info
	}
	return tlsWireCipherInfo{
		name: fmt.Sprintf("SSL2_0x%06X", id),
	}
}

func tlsWireClassifyTLSCipher(id uint16) tlsWireCipherInfo {
	if info, ok := tlsWireTLSCiphers[id]; ok {
		return info
	}
	name := tls.CipherSuiteName(id)
	if name == "" || !tlsWireIsPrintableASCII(name) {
		name = fmt.Sprintf("0x%04X", id)
	}
	upper := strings.ToUpper(name)
	is3DES := strings.Contains(upper, "_3DES_")
	isDES := strings.Contains(upper, "_DES_") || strings.Contains(upper, "_DES40_")
	isIDEA := strings.Contains(upper, "_IDEA_")
	isRC2 := strings.Contains(upper, "_RC2_")
	return tlsWireCipherInfo{
		name:     name,
		isCBC:    strings.Contains(upper, "_CBC_"),
		is64Bit:  is3DES || isDES || isIDEA || isRC2,
		isRC4:    strings.Contains(upper, "_RC4_"),
		isMedium: is3DES,
		isNull:   strings.Contains(upper, "_WITH_NULL_"),
		isAnon:   strings.Contains(upper, "_ANON_"),
		isExport: strings.Contains(upper, "_EXPORT"),
		usesDHE:  strings.Contains(upper, "_DHE_") || strings.Contains(upper, "_DH_ANON_"),
	}
}

func tlsWireApplyCipherInfo(res *tlsWireResult, info tlsWireCipherInfo) {
	res.cipherSuiteName = info.name
	res.isCBC = info.isCBC
	res.is64BitBlock = info.is64Bit
	res.isRC4 = info.isRC4
	res.isMedium = info.isMedium
	res.isNullEncryption = info.isNull
	res.isAnonymous = info.isAnon
	res.isExport = info.isExport
}

func tlsWireIsPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
