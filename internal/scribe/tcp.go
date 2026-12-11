package scribe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

const (
	defaultTCPTimeout     = 10 * time.Second
	maxTCPExchangeLen     = 65536
	maxMySQLPacketPayload = 1024
)

// allCipherSuites returns every modern and legacy TLS cipher suite supported by
// Go's crypto/tls so older appliances and legacy TLS endpoints remain scannable.
func allCipherSuites() []uint16 {
	modern := tls.CipherSuites()
	legacy := tls.InsecureCipherSuites()
	ids := make([]uint16, 0, len(modern)+len(legacy))
	for _, cs := range modern {
		ids = append(ids, cs.ID)
	}
	for _, cs := range legacy {
		ids = append(ids, cs.ID)
	}
	return ids
}

// scannerTLSConfig builds a permissive TLS client configuration for scanning.
// Scanned targets routinely present self-signed, expired, mismatched, or legacy
// certificates; certificate validation must never prevent vulnerability checks.
func scannerTLSConfig(serverName string) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // scanner observes endpoints rather than trusting certs
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       allCipherSuites(),
	}
	if serverName != "" && net.ParseIP(serverName) == nil {
		cfg.ServerName = serverName
	}
	return cfg
}

// TCPExchange implements the "tcp.exchange" capability using scannerTLSConfig,
// bypassing stock tcpcap.Function's verified TLS 1.2+ handshake so invalid
// certificates or legacy TLS versions never block raw TCP probes.
// An empty payload and a {frame = "mysql_packet"} read selector read a
// complete MySQL packet (four-byte header and up to 1024 payload bytes).
// The response carries packet_hex so binary bytes survive the UTF-8 Lua bridge.
// The standalone plaintext mysql_greeting selector uses the same frame reader,
// validates the initial handshake and returns only the version and UTC time.
func TCPExchange(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("explicit TCP endpoint required")
	}
	steps := [][]any{args}
	isSequence := false
	if len(args) == 1 {
		if sequence, ok := args[0].([]any); ok {
			isSequence = true
			if len(sequence) == 0 || len(sequence) > 16 {
				return nil, fmt.Errorf("session requires 1..16 exchanges")
			}
			steps = nil
			for _, item := range sequence {
				pair, isPair := item.([]any)
				if !isPair {
					return nil, fmt.Errorf("session exchanges must be arrays")
				}
				steps = append(steps, pair)
			}
		}
	}
	for _, step := range steps {
		if len(step) == 2 {
			if selector, ok := step[1].(map[string]any); ok {
				frame, _ := selector["frame"].(string)
				if frame == "mysql_greeting" && (isSequence || target.TLS) {
					return nil, fmt.Errorf("MySQL greeting requires a standalone plaintext read")
				}
			}
		}
		if _, err := tcpStep(nil, step); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, defaultTCPTimeout)
	defer cancel()
	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			return nil, deadlineErr
		}
	}

	result := map[string]any{}
	var stream net.Conn = conn
	if target.TLS {
		secure := tls.Client(conn, scannerTLSConfig(target.Host))
		if hsErr := secure.HandshakeContext(ctx); hsErr != nil {
			return nil, hsErr
		}
		state := secure.ConnectionState()
		if facts := tlsFacts(&state); facts != nil {
			result["tls"] = facts
		} else {
			result["tls"] = map[string]any{
				"version":      int64(state.Version),
				"cipher_suite": tls.CipherSuiteName(state.CipherSuite),
				"verified":     false,
			}
		}
		stream = secure
	}

	var reader io.Reader = stream
	// A standalone framed step can read exactly its packet without read-ahead.
	// Keep buffering the existing modes and multi-step exchanges.
	standaloneFrame := false
	if len(args) == 2 {
		_, standaloneFrame = args[1].(map[string]any)
	}
	if !standaloneFrame {
		reader = bufio.NewReaderSize(stream, 4096)
	}
	exchangeStream := struct {
		io.Reader
		io.Writer
	}{reader, stream}
	replies := make([]any, 0, len(steps))
	for _, step := range steps {
		reply, stepErr := tcpStep(exchangeStream, step)
		if stepErr != nil {
			return nil, stepErr
		}
		replies = append(replies, reply)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if isSequence {
		result["replies"] = replies
		return result, nil
	}
	if first, ok := replies[0].(map[string]any); ok {
		for k, v := range first {
			result[k] = v
		}
	}
	return result, nil
}

func tcpStep(stream io.ReadWriter, args []any) (any, error) {
	payload := ""
	readBytes := 0
	writeOnly := false
	delimiter := ""
	mysqlFrame := ""
	if len(args) > 2 {
		return nil, fmt.Errorf("tcp.exchange accepts a payload and optional read selector")
	}
	if len(args) >= 1 {
		var ok bool
		payload, ok = args[0].(string)
		if !ok {
			return nil, fmt.Errorf("payload must be a string")
		}
	}
	if len(args) == 2 {
		switch v := args[1].(type) {
		case int64:
			if v < -1 || v > maxTCPExchangeLen {
				return nil, fmt.Errorf("read byte count must be an integer from -1 to %d", maxTCPExchangeLen)
			}
			readBytes = int(v)
			writeOnly = v == 0
		case map[string]any:
			frame, _ := v["frame"].(string)
			if len(v) != 1 || (frame != "mysql_packet" && frame != "mysql_greeting") || payload != "" {
				return nil, fmt.Errorf("invalid TCP frame selector or nonempty payload")
			}
			mysqlFrame = frame
		case string:
			if v == "" || len(v) > 256 {
				return nil, fmt.Errorf("read delimiter must contain 1 to 256 bytes")
			}
			delimiter = v
		default:
			return nil, fmt.Errorf("read selector must be an integer byte count or string delimiter")
		}
	}
	if len(payload) > maxTCPExchangeLen {
		return nil, fmt.Errorf("payload exceeds 64 KiB")
	}
	if stream == nil {
		return nil, nil
	}
	for payload != "" {
		n, err := io.WriteString(stream, payload)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, io.ErrShortWrite
		}
		payload = payload[n:]
	}
	switch mysqlFrame {
	case "mysql_packet":
		return readMySQLPacket(stream)
	case "mysql_greeting":
		return readMySQLGreeting(stream)
	}
	if writeOnly {
		return map[string]any{"data": "", "eof": false}, nil
	}
	if readBytes == -1 {
		data, err := io.ReadAll(io.LimitReader(stream, maxTCPExchangeLen+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxTCPExchangeLen {
			slog.Warn("TCP exchange reply exceeded 64 KiB; returning truncated data")
			return map[string]any{"data": string(data[:maxTCPExchangeLen]), "eof": false, "truncated": true}, nil
		}
		return map[string]any{"data": string(data), "eof": true}, nil
	}
	bufferSize := maxTCPExchangeLen
	if readBytes > 0 {
		bufferSize = readBytes
	}
	buffer := make([]byte, bufferSize)
	var n int
	var err error
	switch {
	case delimiter != "":
		for n < len(buffer) {
			var count int
			count, err = io.ReadFull(stream, buffer[n:n+1])
			n += count
			if err != nil {
				break
			}
			if bytes.HasSuffix(buffer[:n], []byte(delimiter)) {
				break
			}
		}
		if err == nil && !bytes.HasSuffix(buffer[:n], []byte(delimiter)) {
			slog.Warn("TCP exchange delimiter absent within 64 KiB; returning partial data")
			return map[string]any{"data": string(buffer[:n]), "eof": false, "truncated": true}, nil
		}
	case readBytes > 0:
		n, err = io.ReadFull(stream, buffer[:readBytes])
	default:
		n, err = stream.Read(buffer)
	}
	if err != nil && (readBytes > 0 || delimiter != "" || err != io.EOF) {
		return nil, err
	}
	return map[string]any{
		"data": string(buffer[:n]),
		"eof":  err == io.EOF,
	}, nil
}

func readMySQLPacket(stream io.Reader) (any, error) {
	packet, err := readMySQLFrame(stream)
	if err != nil {
		return nil, err
	}
	return map[string]any{"packet_hex": hex.EncodeToString(packet)}, nil
}

func readMySQLFrame(stream io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length == 0 || length > maxMySQLPacketPayload {
		return nil, fmt.Errorf("MySQL packet payload length outside 1..%d", maxMySQLPacketPayload)
	}
	packet := make([]byte, len(header)+length)
	copy(packet, header[:])
	if _, err := io.ReadFull(stream, packet[len(header):]); err != nil {
		return nil, err
	}
	return packet, nil
}
