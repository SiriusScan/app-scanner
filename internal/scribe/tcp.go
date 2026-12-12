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
	maxTCPBinaryBytes     = 448 << 10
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
// The standalone plaintext {frame = "mysql_greeting"} selector uses the same
// frame reader, validates the initial handshake, and returns the version and UTC time.
// A single {frame = "redis_hello"} argument sends a fixed Redis HELLO request
// and returns typed server facts.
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
	// Typed exchanges use a fixed request on the same bounded endpoint
	// transport. Keep them separate from arbitrary multi-step sessions.
	redisHello := false
	if len(args) == 1 {
		if options, ok := args[0].(map[string]any); ok {
			frame, _ := options["frame"].(string)
			if len(options) != 1 || frame != "redis_hello" {
				return nil, fmt.Errorf("unrecognized TCP exchange frame")
			}
			redisHello = true
		}
	}
	var steps []tcpExchangeStep
	var isSequence, binary bool
	if !redisHello {
		var err error
		steps, isSequence, binary, err = parseTCPPlan(args)
		if err != nil {
			return nil, err
		}
		for _, step := range steps {
			if step.mysqlFrame == "mysql_greeting" && (isSequence || target.TLS) {
				return nil, fmt.Errorf("MySQL greeting requires a standalone plaintext read")
			}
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

	if redisHello {
		n, err := io.WriteString(stream, redisHelloRequest)
		if err != nil {
			return nil, err
		}
		if n != len(redisHelloRequest) {
			return nil, io.ErrShortWrite
		}
		greeting, err := readRedisHello(stream)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for key, value := range greeting {
			result[key] = value
		}
		return result, nil
	}

	var reader io.Reader = stream
	// A standalone framed read consumes exactly one packet without read-ahead.
	standaloneFrame := !isSequence && len(steps) == 1 && steps[0].mysqlFrame != ""
	if !standaloneFrame {
		reader = bufio.NewReaderSize(stream, 4096)
	}
	exchangeStream := struct {
		io.Reader
		io.Writer
	}{reader, stream}
	replies := make([]any, 0, len(steps))
	remaining := maxTCPBinaryBytes
	for _, step := range steps {
		ceiling := maxTCPExchangeLen
		if binary {
			ceiling = min(ceiling, remaining)
		}
		reply, readLen, stepErr := step.run(exchangeStream, ceiling, binary)
		if stepErr != nil {
			return nil, stepErr
		}
		if binary {
			remaining -= readLen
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

type tcpExchangeStep struct {
	payload    string
	readBytes  int
	writeOnly  bool
	delimiter  string
	mysqlFrame string
}

// parseTCPPlan validates every step and option before opening a socket.
func parseTCPPlan(args []any) ([]tcpExchangeStep, bool, bool, error) {
	binary := false
	if len(args) >= 2 {
		if opts, ok := args[len(args)-1].(map[string]any); ok {
			_, session := args[0].([]any)
			if len(args) == 3 && !session || len(args) == 2 && session {
				encoding, ok := opts["encoding"].(string)
				if len(opts) != 1 || !ok || encoding != "hex" {
					return nil, false, false, fmt.Errorf("options must contain only encoding = \"hex\"")
				}
				binary = true
				args = args[:len(args)-1]
			}
		}
	}
	raw := [][]any{args}
	isSequence := false
	if len(args) == 1 {
		if sequence, ok := args[0].([]any); ok {
			isSequence = true
			if len(sequence) == 0 || len(sequence) > 16 {
				return nil, false, false, fmt.Errorf("session requires 1..16 exchanges")
			}
			raw = make([][]any, 0, len(sequence))
			for _, item := range sequence {
				pair, isPair := item.([]any)
				if !isPair {
					return nil, false, false, fmt.Errorf("session exchanges must be arrays")
				}
				raw = append(raw, pair)
			}
		}
	}
	steps := make([]tcpExchangeStep, 0, len(raw))
	outbound, exact := maxTCPBinaryBytes, maxTCPBinaryBytes
	for _, stepArgs := range raw {
		step, err := parseTCPStep(stepArgs, binary, outbound)
		if err != nil {
			return nil, false, false, err
		}
		if binary {
			outbound -= len(step.payload) + len(step.delimiter)
			exact -= max(0, step.readBytes)
			if exact < 0 {
				return nil, false, false, fmt.Errorf("declared replies exceed 448 KiB")
			}
		}
		steps = append(steps, step)
	}
	return steps, isSequence, binary, nil
}

func parseTCPStep(args []any, binary bool, outbound int) (tcpExchangeStep, error) {
	var step tcpExchangeStep
	if len(args) > 2 {
		return step, fmt.Errorf("tcp.exchange accepts a payload and optional read selector")
	}
	if binary && len(args) == 0 {
		return step, fmt.Errorf("binary exchange requires a hex payload")
	}
	if len(args) >= 1 {
		var ok bool
		step.payload, ok = args[0].(string)
		if !ok {
			return step, fmt.Errorf("payload must be a string")
		}
		if binary {
			var err error
			step.payload, err = decodeTCPHex(step.payload, maxTCPExchangeLen, outbound)
			if err != nil {
				return step, fmt.Errorf("payload: %w", err)
			}
		}
	}
	if len(args) == 2 && !(binary && args[1] == nil) {
		switch v := args[1].(type) {
		case int64:
			if v < -1 || v > maxTCPExchangeLen {
				return step, fmt.Errorf("read byte count must be an integer from -1 to %d", maxTCPExchangeLen)
			}
			step.readBytes = int(v)
			step.writeOnly = v == 0
		case map[string]any:
			frame, _ := v["frame"].(string)
			if binary || len(v) != 1 || (frame != "mysql_packet" && frame != "mysql_greeting") || step.payload != "" {
				return step, fmt.Errorf("invalid TCP frame selector or nonempty payload")
			}
			step.mysqlFrame = frame
		case string:
			step.delimiter = v
			if binary {
				var err error
				step.delimiter, err = decodeTCPHex(v, 256, outbound-len(step.payload))
				if err != nil {
					return step, fmt.Errorf("read delimiter: %w", err)
				}
			}
			if step.delimiter == "" || len(step.delimiter) > 256 {
				return step, fmt.Errorf("read delimiter must contain 1 to 256 bytes")
			}
		default:
			return step, fmt.Errorf("read selector must be an integer byte count, string delimiter, or frame map")
		}
	}
	if len(step.payload) > maxTCPExchangeLen {
		return step, fmt.Errorf("payload exceeds 64 KiB")
	}
	return step, nil
}

func decodeTCPHex(value string, limit, remaining int) (string, error) {
	if len(value) > 2*limit {
		return "", fmt.Errorf("hex value exceeds %d decoded bytes", limit)
	}
	if len(value) > 2*remaining {
		return "", fmt.Errorf("outbound bytes exceed 448 KiB")
	}
	data, err := hex.DecodeString(value)
	return string(data), err
}

func formatTCPReply(data []byte, eof, binary bool) map[string]any {
	if binary {
		return map[string]any{"data_hex": hex.EncodeToString(data), "eof": eof}
	}
	return map[string]any{"data": string(data), "eof": eof}
}

func tcpReplyOverflow(ceiling int) error {
	if ceiling == maxTCPExchangeLen {
		return fmt.Errorf("reply exceeds 64 KiB")
	}
	return fmt.Errorf("reply exceeds %d bytes", ceiling)
}

func (step tcpExchangeStep) run(stream io.ReadWriter, ceiling int, binary bool) (map[string]any, int, error) {
	if step.readBytes > ceiling {
		return nil, 0, fmt.Errorf("exact reply exceeds remaining binary reply budget")
	}
	for payload := step.payload; payload != ""; {
		n, err := io.WriteString(stream, payload)
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			return nil, 0, io.ErrShortWrite
		}
		payload = payload[n:]
	}
	switch step.mysqlFrame {
	case "mysql_packet":
		reply, err := readMySQLPacket(stream)
		return reply, 0, err
	case "mysql_greeting":
		reply, err := readMySQLGreeting(stream)
		return reply, 0, err
	}
	if step.writeOnly {
		return formatTCPReply(nil, false, binary), 0, nil
	}
	if step.readBytes == -1 {
		data, err := io.ReadAll(io.LimitReader(stream, int64(ceiling)+1))
		if err != nil {
			return nil, 0, err
		}
		if len(data) > ceiling {
			if binary {
				return nil, 0, tcpReplyOverflow(ceiling)
			}
			slog.Warn("TCP exchange reply exceeded 64 KiB; returning truncated data")
			return map[string]any{"data": string(data[:ceiling]), "eof": false, "truncated": true}, ceiling, nil
		}
		return formatTCPReply(data, true, binary), len(data), nil
	}
	bufferSize := ceiling
	switch {
	case step.readBytes > 0:
		bufferSize = step.readBytes
	case binary && step.delimiter == "":
		// Detect overflow within the default single read.
		bufferSize++
	}
	buffer := make([]byte, bufferSize)
	var n int
	var err error
	switch {
	case step.delimiter != "":
		// Read only through the delimiter without consuming subsequent frames.
		for n < len(buffer) {
			var count int
			count, err = io.ReadFull(stream, buffer[n:n+1])
			n += count
			if err != nil {
				break
			}
			if bytes.HasSuffix(buffer[:n], []byte(step.delimiter)) {
				break
			}
		}
		if err == nil && !bytes.HasSuffix(buffer[:n], []byte(step.delimiter)) {
			if binary {
				if ceiling == maxTCPExchangeLen {
					return nil, 0, fmt.Errorf("reply delimiter absent within 64 KiB")
				}
				return nil, 0, fmt.Errorf("reply delimiter absent within %d bytes", ceiling)
			}
			slog.Warn("TCP exchange delimiter absent within 64 KiB; returning partial data")
			return map[string]any{"data": string(buffer[:n]), "eof": false, "truncated": true}, n, nil
		}
	case step.readBytes > 0:
		n, err = io.ReadFull(stream, buffer[:step.readBytes])
	default:
		n, err = stream.Read(buffer)
	}
	if err != nil && (step.readBytes > 0 || step.delimiter != "" || err != io.EOF) {
		return nil, 0, err
	}
	if n > ceiling {
		return nil, 0, tcpReplyOverflow(ceiling)
	}
	return formatTCPReply(buffer[:n], err == io.EOF, binary), n, nil
}

func readMySQLPacket(stream io.Reader) (map[string]any, error) {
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
