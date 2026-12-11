package scribe

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

const ldapReplyLimit = 4096

// ldapRootDSE sends one LDAP SearchRequest with an empty base DN, baseObject
// scope, neverDerefAliases, a size limit of one, a time limit of two seconds,
// typesOnly=false, the presence filter (objectClass=*), and one attribute.
func ldapRootDSE(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if len(args) > 1 || len(args) == 1 && args[0] != "naming_contexts_count" {
		return nil, fmt.Errorf("invalid LDAP Root DSE selector")
	}
	countContexts := len(args) == 1
	result, err := searchLDAPRootDSE(ctx, target, countContexts)
	if countContexts && err != nil {
		return nil, fmt.Errorf("LDAP Root DSE request failed")
	}
	return result, err
}

func searchLDAPRootDSE(parent context.Context, target sdk.Target, countContexts bool) (any, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 || target.TLS || net.ParseIP(target.IP) == nil {
		return nil, fmt.Errorf("LDAP Root DSE requires a cleartext TCP IP endpoint and takes no arguments")
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(target.IP, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	request := "\x30\x3e\x02\x01\x01\x63\x39" +
		"\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x01\x02\x01\x02\x01\x01\x00" +
		"\x87\x0bobjectClass\x30\x19\x04\x17supportedSASLMechanisms"
	if countContexts {
		request = "\x30\x35\x02\x01\x01\x63\x30" +
			"\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x01\x02\x01\x02\x01\x01\x00" +
			"\x87\x0bobjectClass\x30\x10\x04\x0enamingContexts"
	}
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, err
	}
	if countContexts {
		count, complete := readLDAPNamingContexts(conn)
		if !complete {
			return map[string]any{"complete": false}, nil
		}
		return map[string]any{"complete": true, "naming_contexts_count": count}, nil
	}
	mechanisms := readLDAPMechanisms(conn)
	if mechanisms == nil {
		return map[string]any{"complete": false}, nil
	}
	return map[string]any{"complete": true, "advertised_sasl": mechanisms}, nil
}

func readLDAPNamingContexts(stream io.Reader) (int64, bool) {
	reader := &io.LimitedReader{R: stream, N: ldapReplyLimit}
	entry, ok := readLDAPOperation(reader, 0x64)
	if !ok {
		return 0, false
	}
	count, ok := countLDAPEntryContexts(entry)
	if !ok {
		return 0, false
	}
	raw, ok := readLDAPOperation(reader, 0x65)
	if !ok {
		return 0, false
	}
	done := ldapFields(raw)
	code := done.take(0x0a)
	dn, diagnostic := done.take(0x04), done.take(0x04)
	if len(code) != 1 || code[0] != 0 || dn == nil || len(dn) != 0 || diagnostic == nil || len(done) != 0 {
		return 0, false
	}
	return count, true
}

func readLDAPOperation(reader *io.LimitedReader, operation byte) ([]byte, bool) {
	tag, raw, err := readLDAPValue(reader)
	if err != nil || tag != 0x30 {
		return nil, false
	}
	message := ldapFields(raw)
	if id := message.take(0x02); len(id) != 1 || id[0] != 1 {
		return nil, false
	}
	body := message.take(operation)
	return body, body != nil && len(message) == 0
}

func countLDAPEntryContexts(raw []byte) (int64, bool) {
	entry := ldapFields(raw)
	dn, rawAttributes := entry.take(0x04), entry.take(0x30)
	if dn == nil || len(dn) != 0 || rawAttributes == nil || len(entry) != 0 {
		return 0, false
	}
	attributes := ldapFields(rawAttributes)
	if len(attributes) == 0 {
		return 0, true
	}
	attribute := ldapFields(attributes.take(0x30))
	if len(attributes) != 0 || !asciiEqualFold(string(attribute.take(0x04)), "namingContexts") {
		return 0, false
	}
	rawValues := attribute.take(0x31)
	if rawValues == nil || len(attribute) != 0 {
		return 0, false
	}
	values := ldapFields(rawValues)
	var count int64
	for len(values) > 0 {
		if values.take(0x04) == nil {
			return 0, false
		}
		count++
	}
	return count, true
}

func readLDAPMechanisms(stream io.Reader) []any {
	reader := &io.LimitedReader{R: stream, N: ldapReplyLimit}
	var mechanisms []any
	for range 2 { // One SearchResultEntry followed by one SearchResultDone.
		tag, envelope, err := readLDAPValue(reader)
		if err != nil || tag != 0x30 {
			return nil
		}
		message := ldapFields(envelope)
		if id := message.take(0x02); len(id) != 1 || id[0] != 1 || len(message) == 0 {
			return nil
		}
		switch message[0] {
		case 0x64:
			entry := message.take(0x64)
			if mechanisms != nil || len(message) != 0 {
				return nil
			}
			mechanisms = ldapEntryMechanisms(entry)
			if mechanisms == nil {
				return nil
			}
		case 0x65:
			done := ldapFields(message.take(0x65))
			code := done.take(0x0a)
			dn, diagnostic := done.take(0x04), done.take(0x04)
			if len(code) == 1 && code[0] == 0 && dn != nil && len(dn) == 0 &&
				diagnostic != nil && len(done) == 0 && len(message) == 0 {
				return mechanisms
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

func ldapEntryMechanisms(raw []byte) []any {
	entry := ldapFields(raw)
	dn := entry.take(0x04)
	attributes := ldapFields(entry.take(0x30))
	if dn == nil || len(dn) != 0 || len(entry) != 0 {
		return nil
	}
	attribute := ldapFields(attributes.take(0x30))
	if len(attributes) != 0 || !asciiEqualFold(string(attribute.take(0x04)), "supportedSASLMechanisms") {
		return nil
	}
	values := ldapFields(attribute.take(0x31))
	if len(attribute) != 0 || len(values) == 0 {
		return nil
	}
	mechanisms := make([]any, 0, 8)
	seen := make(map[string]bool)
	for len(values) > 0 {
		mechanism := string(values.take(0x04))
		if len(mechanism) == 0 || len(mechanism) > 20 || len(mechanisms) == 24 || seen[mechanism] {
			return nil
		}
		for _, ch := range mechanism {
			if !(ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				return nil
			}
		}
		seen[mechanism] = true
		mechanisms = append(mechanisms, mechanism)
	}
	return mechanisms
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if a[i]|0x20 != b[i]|0x20 {
			return false
		}
	}
	return true
}

// ldapFields consumes only the expected tag and bounds children by their
// enclosing BER value. LDAP requires definite-length encoding (RFC 4511 §5.1).
type ldapFields []byte

func (fields *ldapFields) take(tag byte) []byte {
	data := *fields
	if len(data) < 2 || data[0] != tag {
		return nil
	}
	width := ldapLengthWidth(data[1])
	if width < 0 || len(data) < 2+width {
		return nil
	}
	length := ldapLength(data[1], data[2:2+width])
	if length > len(data)-2-width {
		return nil
	}
	value := data[2+width : 2+width+length]
	*fields = data[2+width+length:]
	return value
}

func readLDAPValue(reader *io.LimitedReader) (byte, []byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:2]); err != nil {
		return 0, nil, err
	}
	width := ldapLengthWidth(header[1])
	if width < 0 {
		return 0, nil, fmt.Errorf("invalid LDAP response length")
	}
	if _, err := io.ReadFull(reader, header[2:2+width]); err != nil {
		return 0, nil, err
	}
	length := ldapLength(header[1], header[2:2+width])
	if int64(length) > reader.N {
		return 0, nil, fmt.Errorf("LDAP response exceeds read limit")
	}
	value := make([]byte, length)
	_, err := io.ReadFull(reader, value)
	return header[0], value, err
}

func ldapLengthWidth(first byte) int {
	if first < 0x80 {
		return 0
	}
	if first == 0x81 || first == 0x82 {
		return int(first & 0x7f)
	}
	return -1
}

func ldapLength(first byte, extra []byte) int {
	if len(extra) == 0 {
		return int(first)
	}
	var length int
	for _, digit := range extra {
		length = length<<8 | int(digit)
	}
	return length
}
