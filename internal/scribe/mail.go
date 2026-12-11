package scribe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

const (
	defaultMailTimeout         = 10 * time.Second
	defaultMailGreetingTimeout = 3 * time.Second
	maxMailLineBytes           = 4096
	maxMailReplyLines          = 128
	maxMailTotalBytes          = 32768
	maxMailAuthMechanisms      = 16
	mailEHLODomain             = "scribe.invalid"
	mailIMAPTag                = "A001"
	mailIMAPLogoutTag          = "A002"
)

var (
	errMailInvalidFraming = errors.New("invalid mail framing")
	errMailLineTooLong    = errors.New("mail response line exceeds limit")
	errMailReplyTooLarge  = errors.New("mail response exceeds byte limit")
	errMailTruncatedLine  = errors.New("truncated mail response line")
)

// MailObservation is the structured, sanitized result of one mail capability exchange.
type MailObservation struct {
	Protocol             string
	Encrypted            bool
	GreetingOK           bool
	CapabilitiesComplete bool
	UpgradeOffered       bool
	LoginDisabled        bool
	PasswordMechanisms   []string
	AuthMechanisms       []string
	CapabilityCount      int
	ReplyCode            int
	FailureReason        string
	BytesReceived        int64
	ObservedAtUnix       int64
	TLSVerified          *bool
	TLSVersion           int
}

func (o MailObservation) toMap() map[string]any {
	pw := make([]any, len(o.PasswordMechanisms))
	for i, m := range o.PasswordMechanisms {
		pw[i] = m
	}
	auth := make([]any, len(o.AuthMechanisms))
	for i, m := range o.AuthMechanisms {
		auth[i] = m
	}
	out := map[string]any{
		"protocol":              o.Protocol,
		"encrypted":             o.Encrypted,
		"greeting_ok":           o.GreetingOK,
		"capabilities_complete": o.CapabilitiesComplete,
		"upgrade_offered":       o.UpgradeOffered,
		"login_disabled":        o.LoginDisabled,
		"password_mechanisms":   pw,
		"auth_mechanisms":       auth,
		"capability_count":      int64(o.CapabilityCount),
		"bytes_received":        o.BytesReceived,
		"observed_at_unix":      o.ObservedAtUnix,
	}
	if o.ReplyCode > 0 {
		out["reply_code"] = int64(o.ReplyCode)
	}
	if o.FailureReason != "" {
		out["failure_reason"] = o.FailureReason
	}
	if o.TLSVerified != nil {
		out["tls_verified"] = *o.TLSVerified
	}
	if o.TLSVersion > 0 {
		out["tls_version"] = int64(o.TLSVersion)
	}
	return out
}

// MailCapabilities implements the "mail.capabilities" capability using
// scannerTLSConfig when Target.TLS is true, so self-signed or legacy mail
// certificates on implicit TLS listeners never block capability observation.
func MailCapabilities(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return mailCapabilitiesWithOptions(ctx, target, args, defaultMailTimeout, defaultMailGreetingTimeout, time.Now)
}

func mailCapabilitiesWithOptions(ctx context.Context, target sdk.Target, args []any, timeout, greetingTimeout time.Duration, nowFn func() time.Time) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("explicit TCP endpoint required")
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("mail.capabilities accepts no arguments")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := target.Host
	if target.IP != "" {
		host = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(callCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(callCtx, func() { _ = conn.Close() })
	defer stop()

	deadline, _ := callCtx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	var stream net.Conn = conn
	encrypted := false
	var tlsVerified *bool
	tlsVersion := 0
	if target.TLS {
		secure := tls.Client(conn, scannerTLSConfig(target.Host))
		if hsErr := secure.HandshakeContext(callCtx); hsErr != nil {
			return nil, hsErr
		}
		state := secure.ConnectionState()
		encrypted = true
		verified := false
		tlsVerified = &verified
		tlsVersion = int(state.Version)
		stream = secure
	}

	greetDeadline := time.Now().Add(greetingTimeout)
	if greetDeadline.After(deadline) {
		greetDeadline = deadline
	}
	_ = stream.SetReadDeadline(greetDeadline)

	obs := observeMailStream(stream, func() {
		_ = stream.SetDeadline(deadline)
	}, encrypted, nowFn().UTC())
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	obs.TLSVerified = tlsVerified
	obs.TLSVersion = tlsVersion
	return obs.toMap(), nil
}

type mailBoundedReader struct {
	r     *bufio.Reader
	total int64
}

func newMailBoundedReader(r io.Reader) *mailBoundedReader {
	return &mailBoundedReader{r: bufio.NewReaderSize(r, 4096)}
}

func (b *mailBoundedReader) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := b.r.ReadSlice('\n')
		b.total += int64(len(frag))
		if b.total > maxMailTotalBytes {
			return "", errMailReplyTooLarge
		}
		if len(buf)+len(frag) > maxMailLineBytes {
			return "", errMailLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return "", io.EOF
			}
			return "", errMailTruncatedLine
		}
		return "", err
	}
	for _, c := range buf {
		if c == 0 {
			return "", errMailInvalidFraming
		}
	}
	line := string(buf)
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, nil
}

func observeMailStream(stream io.ReadWriter, afterGreeting func(), encrypted bool, observedAt time.Time) MailObservation {
	obs := MailObservation{
		Encrypted:      encrypted,
		ObservedAtUnix: observedAt.Unix(),
	}
	br := newMailBoundedReader(stream)

	firstLine, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		if errors.Is(err, io.EOF) {
			obs.FailureReason = "greeting_eof"
		} else if isMailTimeout(err) {
			obs.FailureReason = "greeting_timeout"
		} else {
			obs.FailureReason = "greeting_incomplete"
		}
		return obs
	}
	if afterGreeting != nil {
		afterGreeting()
	}

	if code, sep, _, ok := parseSMTPReplyLine(firstLine); ok && (code == 220 || code == 421 || code == 554) {
		return observeSMTPExchange(stream, br, code, sep, obs)
	}

	if strings.HasPrefix(firstLine, "* ") {
		fields := splitMailSpace(firstLine[2:])
		if len(fields) > 0 {
			status := strings.ToUpper(fields[0])
			if status == "OK" || status == "PREAUTH" || status == "BYE" {
				return observeIMAPExchange(stream, br, status, obs)
			}
		}
	}

	if isPOP3Prefix(firstLine, "+OK") || isPOP3Prefix(firstLine, "-ERR") {
		return observePOP3Exchange(stream, br, isPOP3Prefix(firstLine, "+OK"), obs)
	}

	obs.FailureReason = "unrecognized_protocol"
	return obs
}

func observeSMTPExchange(stream io.Writer, br *mailBoundedReader, greetCode int, greetSep byte, obs MailObservation) MailObservation {
	obs.Protocol = "smtp"
	obs.ReplyCode = greetCode
	if greetSep == '-' {
		if err := drainSMTPReplies(br, greetCode); err != nil {
			obs.BytesReceived = br.total
			obs.FailureReason = "greeting_incomplete"
			return obs
		}
	}
	obs.BytesReceived = br.total
	if greetCode != 220 {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeMailAll(stream, "EHLO "+mailEHLODomain+"\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	firstReply, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	code, sep, _, ok := parseSMTPReplyLine(firstReply)
	if !ok {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	obs.ReplyCode = code
	if code != 250 {
		if sep == '-' {
			_ = drainSMTPReplies(br, code)
			obs.BytesReceived = br.total
		}
		_ = writeMailAll(stream, "QUIT\r\n")
		obs.FailureReason = "capabilities_rejected"
		return obs
	}

	// Per RFC 5321 §4.1.1.1, line 1 is ehlo-greet; capabilities are lines 2..N.
	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}
	if sep == '-' {
		lines := 1
		for {
			lines++
			if lines > maxMailReplyLines {
				obs.BytesReceived = br.total
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			line, err := br.readLine()
			obs.BytesReceived = br.total
			if err != nil {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			lCode, lSep, rest, lOK := parseSMTPReplyLine(line)
			if !lOK || lCode != 250 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			parseSMTPCapLine(rest, capSeen, authSeen, pwSeen, &obs.UpgradeOffered)
			if lSep != '-' {
				break
			}
		}
	}

	_ = writeMailAll(stream, "QUIT\r\n")
	obs.CapabilitiesComplete = true
	obs.CapabilityCount = len(capSeen)
	obs.AuthMechanisms = sortedMailKeys(authSeen, maxMailAuthMechanisms)
	obs.PasswordMechanisms = sortedMailKeys(pwSeen, maxMailAuthMechanisms)
	return obs
}

func drainSMTPReplies(br *mailBoundedReader, expectedCode int) error {
	for lines := 1; lines < maxMailReplyLines; lines++ {
		line, err := br.readLine()
		if err != nil {
			return err
		}
		code, sep, _, ok := parseSMTPReplyLine(line)
		if !ok || code != expectedCode {
			return errMailInvalidFraming
		}
		if sep != '-' {
			return nil
		}
	}
	return errMailReplyTooLarge
}

func parseSMTPCapLine(rest string, capSeen, authSeen, pwSeen map[string]struct{}, upgradeOffered *bool) {
	fields := splitMailSpace(rest)
	if len(fields) == 0 {
		return
	}
	kw := strings.ToUpper(fields[0])
	switch {
	case kw == "STARTTLS":
		capSeen["STARTTLS"] = struct{}{}
		*upgradeOffered = true
	case kw == "AUTH":
		capSeen["AUTH"] = struct{}{}
		recordSMTPMechs(fields[1:], authSeen, pwSeen)
	case strings.HasPrefix(kw, "AUTH="):
		capSeen["AUTH"] = struct{}{}
		mechs := make([]string, 0, len(fields))
		if first := strings.TrimPrefix(kw, "AUTH="); first != "" {
			mechs = append(mechs, first)
		}
		mechs = append(mechs, fields[1:]...)
		recordSMTPMechs(mechs, authSeen, pwSeen)
	default:
		if isMailSASLToken(kw) {
			capSeen[kw] = struct{}{}
		}
	}
}

func recordSMTPMechs(tokens []string, authSeen, pwSeen map[string]struct{}) {
	for _, raw := range tokens {
		m := strings.ToUpper(raw)
		if !isMailSASLToken(m) {
			continue
		}
		authSeen[m] = struct{}{}
		if m == "PLAIN" || m == "LOGIN" {
			pwSeen[m] = struct{}{}
		}
	}
}

func observeIMAPExchange(stream io.Writer, br *mailBoundedReader, greetStatus string, obs MailObservation) MailObservation {
	obs.Protocol = "imap"
	if greetStatus == "PREAUTH" {
		_ = writeMailAll(stream, mailIMAPTag+" LOGOUT\r\n")
		obs.FailureReason = "greeting_preauth"
		return obs
	}
	if greetStatus != "OK" {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeMailAll(stream, mailIMAPTag+" CAPABILITY\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	sawCapability := false
	hasIMAPToken := false
	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}

	for lines := 0; lines < maxMailReplyLines; lines++ {
		line, err := br.readLine()
		obs.BytesReceived = br.total
		if err != nil {
			obs.FailureReason = "capabilities_incomplete"
			return obs
		}
		if strings.HasPrefix(line, "* ") {
			uFields := splitMailSpace(line[2:])
			if len(uFields) == 0 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			uKind := strings.ToUpper(uFields[0])
			if uKind == "CAPABILITY" {
				sawCapability = true
				parseIMAPTokens(uFields[1:], capSeen, authSeen, pwSeen, &hasIMAPToken, &obs.UpgradeOffered, &obs.LoginDisabled)
				continue
			}
			if uKind == "BYE" {
				obs.FailureReason = "capabilities_rejected"
				return obs
			}
			continue
		}
		if hasMailFoldPrefix(line, mailIMAPTag+" ") {
			rest := strings.TrimLeft(line[len(mailIMAPTag)+1:], " \t")
			tFields := splitMailSpace(rest)
			if len(tFields) == 0 {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			status := strings.ToUpper(tFields[0])
			_ = writeMailAll(stream, mailIMAPLogoutTag+" LOGOUT\r\n")
			if status != "OK" {
				obs.FailureReason = "capabilities_rejected"
				return obs
			}
			if !sawCapability {
				if tokens, ok := extractIMAPCapCode(rest[len(tFields[0]):]); ok {
					sawCapability = true
					parseIMAPTokens(tokens, capSeen, authSeen, pwSeen, &hasIMAPToken, &obs.UpgradeOffered, &obs.LoginDisabled)
				}
			}
			if !sawCapability || !hasIMAPToken {
				obs.FailureReason = "capabilities_incomplete"
				return obs
			}
			obs.CapabilitiesComplete = true
			obs.CapabilityCount = len(capSeen)
			obs.AuthMechanisms = sortedMailKeys(authSeen, maxMailAuthMechanisms)
			obs.PasswordMechanisms = sortedMailKeys(pwSeen, maxMailAuthMechanisms)
			return obs
		}
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	obs.FailureReason = "capabilities_incomplete"
	return obs
}

func extractIMAPCapCode(afterStatus string) ([]string, bool) {
	trimmed := strings.TrimLeft(afterStatus, " \t")
	if !strings.HasPrefix(trimmed, "[") {
		return nil, false
	}
	end := strings.IndexByte(trimmed, ']')
	if end <= 1 {
		return nil, false
	}
	fields := splitMailSpace(trimmed[1:end])
	if len(fields) < 2 || !strings.EqualFold(fields[0], "CAPABILITY") {
		return nil, false
	}
	return fields[1:], true
}

func parseIMAPTokens(tokens []string, capSeen, authSeen, pwSeen map[string]struct{}, hasIMAPToken, upgradeOffered, loginDisabled *bool) {
	for _, raw := range tokens {
		tok := strings.ToUpper(raw)
		if tok == "" {
			continue
		}
		if tok == "IMAP4REV1" || tok == "IMAP4REV2" || tok == "IMAP4" {
			*hasIMAPToken = true
		}
		if tok == "STARTTLS" {
			*upgradeOffered = true
		}
		if tok == "LOGINDISABLED" {
			*loginDisabled = true
		}
		if strings.HasPrefix(tok, "AUTH=") {
			mech := strings.TrimPrefix(tok, "AUTH=")
			if isMailSASLToken(mech) {
				authSeen[mech] = struct{}{}
				if mech == "PLAIN" {
					pwSeen["PLAIN"] = struct{}{}
				}
			}
		}
		if isMailIMAPCapToken(tok) {
			capSeen[tok] = struct{}{}
		}
	}
}

func observePOP3Exchange(stream io.Writer, br *mailBoundedReader, greetOK bool, obs MailObservation) MailObservation {
	obs.Protocol = "pop3"
	if !greetOK {
		obs.FailureReason = "greeting_rejected"
		return obs
	}
	obs.GreetingOK = true

	if err := writeMailAll(stream, "CAPA\r\n"); err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	firstReply, err := br.readLine()
	obs.BytesReceived = br.total
	if err != nil {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}
	if isPOP3Prefix(firstReply, "-ERR") {
		_ = writeMailAll(stream, "QUIT\r\n")
		obs.FailureReason = "capabilities_rejected"
		return obs
	}
	if !isPOP3Prefix(firstReply, "+OK") {
		obs.FailureReason = "capabilities_incomplete"
		return obs
	}

	capSeen := map[string]struct{}{}
	authSeen := map[string]struct{}{}
	pwSeen := map[string]struct{}{}
	for lines := 0; lines < maxMailReplyLines; lines++ {
		line, err := br.readLine()
		obs.BytesReceived = br.total
		if err != nil {
			obs.FailureReason = "capabilities_incomplete"
			return obs
		}
		if line == "." {
			_ = writeMailAll(stream, "QUIT\r\n")
			obs.CapabilitiesComplete = true
			obs.CapabilityCount = len(capSeen)
			obs.AuthMechanisms = sortedMailKeys(authSeen, maxMailAuthMechanisms)
			obs.PasswordMechanisms = sortedMailKeys(pwSeen, maxMailAuthMechanisms)
			return obs
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		fields := splitMailSpace(line)
		if len(fields) == 0 {
			continue
		}
		tag := strings.ToUpper(fields[0])
		if isMailSASLToken(tag) {
			capSeen[tag] = struct{}{}
		}
		switch tag {
		case "STLS":
			obs.UpgradeOffered = true
		case "USER":
			pwSeen["USER"] = struct{}{}
		case "SASL":
			for _, raw := range fields[1:] {
				m := strings.ToUpper(raw)
				if !isMailSASLToken(m) {
					continue
				}
				authSeen[m] = struct{}{}
				if m == "PLAIN" || m == "LOGIN" {
					pwSeen[m] = struct{}{}
				}
			}
		}
	}

	obs.FailureReason = "capabilities_incomplete"
	return obs
}

func parseSMTPReplyLine(line string) (code int, sep byte, rest string, ok bool) {
	if len(line) < 3 {
		return 0, 0, "", false
	}
	for i := 0; i < 3; i++ {
		if line[i] < '0' || line[i] > '9' {
			return 0, 0, "", false
		}
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	if len(line) == 3 {
		return code, 0, "", true
	}
	sep = line[3]
	if sep != ' ' && sep != '-' {
		return 0, 0, "", false
	}
	return code, sep, line[4:], true
}

func isPOP3Prefix(line, prefix string) bool {
	if !strings.HasPrefix(line, prefix) {
		return false
	}
	if len(line) == len(prefix) {
		return true
	}
	next := line[len(prefix)]
	return next == ' ' || next == '\t'
}

func hasMailFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func splitMailSpace(s string) []string {
	var fields []string
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if start >= 0 {
				fields = append(fields, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		fields = append(fields, s[start:])
	}
	return fields
}

func isMailSASLToken(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isMailIMAPCapToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=' || c == '.' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func sortedMailKeys(set map[string]struct{}, limit int) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func writeMailAll(w io.Writer, s string) error {
	for len(s) > 0 {
		n, err := io.WriteString(w, s)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		s = s[n:]
	}
	return nil
}

func isMailTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
