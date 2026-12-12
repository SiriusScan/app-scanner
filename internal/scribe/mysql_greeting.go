package scribe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// readMySQLGreeting reads the first classic protocol v10 handshake and exposes
// only the server-version field and the scanner's UTC observation time.
func readMySQLGreeting(stream io.Reader) (map[string]any, error) {
	packet, err := readMySQLFrame(stream)
	if err != nil {
		return nil, err
	}
	version, err := mysqlGreetingVersion(packet[3], packet[4:])
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"server_version": version,
		"observed_at":    time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func mysqlGreetingVersion(sequence byte, payload []byte) (string, error) {
	invalid := fmt.Errorf("invalid MySQL protocol v10 greeting")
	if sequence != 0 || len(payload) < 2 || payload[0] != 10 {
		return "", invalid
	}
	version, fixedAndTail, ok := bytes.Cut(payload[1:], []byte{0})
	if !ok || len(version) == 0 || len(version) > 128 || len(fixedAndTail) < 31 {
		return "", invalid
	}
	for _, c := range version {
		if c < 0x20 || c > 0x7e {
			return "", invalid
		}
	}
	// Thread ID, challenge prefix, filler, then capability and status fields.
	if fixedAndTail[12] != 0 {
		return "", invalid
	}
	low := binary.LittleEndian.Uint16(fixedAndTail[13:15])
	high := binary.LittleEndian.Uint16(fixedAndTail[18:20])
	const protocol41 = 0x0200
	const secureConnection = 0x8000
	const pluginAuth = 0x0008 // upper capability word
	if low&protocol41 == 0 {
		return "", invalid
	}
	tail := fixedAndTail[31:]
	if low&secureConnection != 0 {
		length := 13
		if high&pluginAuth != 0 {
			authLength := int(fixedAndTail[20])
			// MariaDB can advertise 20 challenge bytes and immediately
			// append the plugin name. MySQL includes the NUL in 21.
			if authLength < 20 {
				return "", invalid
			}
			length = authLength - 8
		}
		if len(tail) < length || (length >= 13 && tail[length-1] != 0) {
			return "", invalid
		}
		tail = tail[length:]
	}
	if high&pluginAuth != 0 {
		name, trailing, found := bytes.Cut(tail, []byte{0})
		if !found || len(name) == 0 || len(trailing) != 0 {
			return "", invalid
		}
	} else if len(tail) != 0 {
		return "", invalid
	}
	return string(version), nil
}
