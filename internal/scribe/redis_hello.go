package scribe

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"time"
)

// HELLO 3 uses the connection's default identity and changes only the RESP
// dialect of this connection. Redis 6.0 requires the explicit version.
const redisHelloRequest = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"

// readRedisHello consumes one complete RESP3 HELLO map. The connection can
// remain open. Only the two declarations used by the module leave this parser.
func readRedisHello(stream io.Reader) (map[string]any, error) {
	reader := bufio.NewReaderSize(io.LimitReader(stream, maxTCPExchangeLen), 1024)
	kind, count, err := redisRESPHeader(reader)
	if err != nil || kind != '%' || count < 3 || count > 32 {
		return nil, fmt.Errorf("expected a bounded RESP3 HELLO map")
	}

	var product, version, mode, role string
	var protocol int64
	seen := make(map[string]bool)
	for range count {
		kind, length, err := redisRESPHeader(reader)
		if err != nil || kind != '$' || length < 1 || length > 64 {
			return nil, fmt.Errorf("invalid HELLO field name")
		}
		key, err := redisRESPString(reader, length)
		if err != nil || seen[key] {
			return nil, fmt.Errorf("invalid or duplicate HELLO field name")
		}
		seen[key] = true

		kind, length, err = redisRESPHeader(reader)
		if err != nil {
			return nil, err
		}
		switch key {
		case "server", "version", "mode", "role":
			if kind != '$' || length < 1 || length > 64 {
				return nil, fmt.Errorf("invalid HELLO declaration")
			}
			value, err := redisRESPString(reader, length)
			if err != nil {
				return nil, err
			}
			switch key {
			case "server":
				product = value
			case "version":
				version = value
			case "mode":
				mode = value
			case "role":
				role = value
			}
		case "proto":
			if kind != ':' {
				return nil, fmt.Errorf("invalid HELLO protocol")
			}
			protocol = length
		case "id":
			if kind != ':' || length < 0 {
				return nil, fmt.Errorf("invalid HELLO connection ID")
			}
		default:
			if key == "modules" && kind != '*' {
				return nil, fmt.Errorf("invalid HELLO module list")
			}
			if err := skipRedisRESP(reader, kind, length, 0); err != nil {
				return nil, err
			}
		}
	}
	if product == "" || version == "" || protocol != 3 {
		return nil, fmt.Errorf("incomplete RESP3 HELLO declaration")
	}

	// The upstream Redis greeting has only these fields. Extensions can
	// identify another product even when the server field says "redis".
	standardFields := seen["id"] && seen["mode"] && seen["modules"] &&
		((len(seen) == 6 && mode == "sentinel") ||
			(len(seen) == 7 && (mode == "standalone" || mode == "cluster") &&
				(role == "master" || role == "replica" || role == "slave")))
	return map[string]any{
		"server": product, "version": version, "standard_fields": standardFields,
		"observed_at": time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func redisRESPHeader(reader *bufio.Reader) (byte, int64, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) < 4 || line[len(line)-2] != '\r' {
		return 0, 0, fmt.Errorf("invalid RESP3 header")
	}
	switch line[0] {
	case '$', '*', '%', ':':
		number := string(line[1 : len(line)-2])
		value, err := strconv.ParseInt(number, 10, 64)
		if err == nil && strconv.FormatInt(value, 10) == number {
			return line[0], value, nil
		}
	}
	return 0, 0, fmt.Errorf("unsupported or malformed RESP3 header")
}

func redisRESPString(reader *bufio.Reader, length int64) (string, error) {
	data := make([]byte, length+2)
	if _, err := io.ReadFull(reader, data); err != nil {
		return "", err
	}
	if data[length] != '\r' || data[length+1] != '\n' {
		return "", fmt.Errorf("invalid RESP3 string terminator")
	}
	return string(data[:length]), nil
}

func skipRedisRESP(reader *bufio.Reader, kind byte, size int64, depth int) error {
	if depth > 8 {
		return fmt.Errorf("RESP3 greeting nesting limit exceeded")
	}
	switch kind {
	case ':':
		return nil
	case '$':
		if size < 0 || size > maxTCPExchangeLen {
			return fmt.Errorf("invalid RESP3 string size")
		}
		if _, err := io.CopyN(io.Discard, reader, size); err != nil {
			return err
		}
		_, err := redisRESPString(reader, 0)
		return err
	case '*', '%':
		if size < 0 || size > 1024 {
			return fmt.Errorf("invalid RESP3 collection size")
		}
		if kind == '%' {
			size *= 2
		}
		for range size {
			kind, itemSize, err := redisRESPHeader(reader)
			if err != nil {
				return err
			}
			if err := skipRedisRESP(reader, kind, itemSize, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("unexpected RESP3 value")
}
