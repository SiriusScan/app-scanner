package scribe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

const (
	defaultXMPPTimeout   = 10 * time.Second
	maxXMPPReadBytes     = int64(64 << 10)
	maxXMPPTokens        = 4096
	maxXMPPDepth         = 16
	maxXMPPMechanisms    = 32
	maxXMPPMechanismLen  = 64
	maxXMPPDomainLen     = 253
	maxXMPPVersionLen    = 32
	xmppStreamsNamespace = "http://etherx.jabber.org/streams"
	xmppClientNamespace  = "jabber:client"
	xmppServerNamespace  = "jabber:server"
	xmppTLSNamespace     = "urn:ietf:params:xml:ns:xmpp-tls"
	xmppSASLNamespace    = "urn:ietf:params:xml:ns:xmpp-sasl"
	xmppErrorsNamespace  = "urn:ietf:params:xml:ns:xmpp-streams"
)

type xmppFeatures struct {
	ProtocolValid         bool
	FeaturesComplete      bool
	Truncated             bool
	Contradictory         bool
	StreamRole            string
	StreamVersion         string
	StartTLSOffered       bool
	StartTLSRequired      bool
	StartTLSOptional      bool
	SASLMechanismsPresent bool
	SASLMechanisms        []string
	StreamError           string
	ErrorCode             string
	BytesRead             int64
}

// XMPPFeatures implements the "xmpp.features" capability using bounded Go
// standard XML stream parsing and scannerTLSConfig on direct-TLS endpoints.
// It sends one credential-free RFC 6120 opening <stream:stream> header to the
// task's selected TCP endpoint, parses pre-authentication <stream:features>,
// and closes the connection without authenticating or following external hosts.
//
// Once github.com/SiriusScan/scribe ships capability/xmppcap, this function
// can delegate directly to xmppcap.New with scannerTLSConfig.
func XMPPFeatures(ctx context.Context, target sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if target.Protocol != "tcp" || target.Port == 0 {
		return nil, fmt.Errorf("explicit TCP endpoint required")
	}
	role, domain, err := parseXMPPArgs(args, target.Host)
	if err != nil {
		return nil, err
	}
	header, err := buildXMPPStreamHeader(role, domain)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, defaultXMPPTimeout)
	defer cancel()

	dialHost := target.Host
	if target.IP != "" {
		dialHost = target.IP
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(int(target.Port))))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	var stream net.Conn = conn
	encrypted := false
	if target.TLS {
		secure := tls.Client(conn, scannerTLSConfig(target.Host))
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		encrypted = true
		stream = secure
	}

	for remaining := header; remaining != ""; {
		n, wErr := io.WriteString(stream, remaining)
		if wErr != nil {
			return nil, wErr
		}
		if n == 0 {
			return nil, io.ErrShortWrite
		}
		remaining = remaining[n:]
	}

	features := parseXMPPStreamFeatures(stream, maxXMPPReadBytes)
	_, _ = io.WriteString(stream, "</stream:stream>")

	if err := ctx.Err(); err != nil && !features.FeaturesComplete && features.StreamError == "" {
		return nil, err
	}

	mechs := make([]string, len(features.SASLMechanisms))
	copy(mechs, features.SASLMechanisms)

	return map[string]any{
		"requested_stream_role":   role,
		"stream_role":             features.StreamRole,
		"stream_version":          features.StreamVersion,
		"encrypted":               encrypted,
		"protocol_valid":          features.ProtocolValid,
		"features_complete":       features.FeaturesComplete,
		"truncated":               features.Truncated,
		"contradictory":           features.Contradictory,
		"starttls_offered":        features.StartTLSOffered,
		"starttls_required":       features.StartTLSRequired,
		"starttls_optional":       features.StartTLSOptional,
		"sasl_mechanisms_present": features.SASLMechanismsPresent,
		"sasl_mechanisms":         mechs,
		"stream_error":            features.StreamError,
		"error_code":              features.ErrorCode,
		"bytes_read":              features.BytesRead,
	}, nil
}

func parseXMPPArgs(args []any, defaultDomain string) (role, domain string, err error) {
	if len(args) != 1 {
		return "", "", fmt.Errorf("xmpp.features requires one options object with stream_role")
	}
	opts, ok := args[0].(map[string]any)
	if !ok {
		return "", "", fmt.Errorf("xmpp.features options must be an object")
	}
	for k := range opts {
		if k != "stream_role" && k != "domain" {
			return "", "", fmt.Errorf("unknown xmpp.features option %q", k)
		}
	}
	rawRole, ok := opts["stream_role"].(string)
	if !ok || (rawRole != "c2s" && rawRole != "s2s") {
		return "", "", fmt.Errorf("xmpp.features stream_role must be 'c2s' or 's2s'")
	}
	domain = defaultDomain
	if rawDomain, present := opts["domain"]; present && rawDomain != nil {
		d, isString := rawDomain.(string)
		if !isString {
			return "", "", fmt.Errorf("xmpp.features domain must be a string")
		}
		if d != "" {
			domain = d
		}
	}
	if !isValidXMPPDomain(domain) {
		return "", "", fmt.Errorf("invalid XMPP stream domain")
	}
	return rawRole, domain, nil
}

func isValidXMPPDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > maxXMPPDomainLen {
		return false
	}
	for i := 0; i < len(domain); i++ {
		b := domain[i]
		if b <= 32 || b >= 127 {
			return false
		}
		switch b {
		case '<', '>', '&', '\'', '"', '\\', '/', '?', '#', '@':
			return false
		}
	}
	return true
}

func buildXMPPStreamHeader(role, domain string) (string, error) {
	xmlns := xmppClientNamespace
	if role == "s2s" {
		xmlns = xmppServerNamespace
	} else if role != "c2s" {
		return "", fmt.Errorf("unsupported XMPP stream role %q", role)
	}
	var escaped bytes.Buffer
	if err := xml.EscapeText(&escaped, []byte(domain)); err != nil {
		return "", err
	}
	return "<?xml version='1.0'?><stream:stream to='" + escaped.String() +
		"' xmlns='" + xmlns +
		"' xmlns:stream='" + xmppStreamsNamespace +
		"' version='1.0'>", nil
}

type xmppLimitReader struct {
	r        io.Reader
	limit    int64
	read     int64
	overflow bool
}

func (l *xmppLimitReader) Read(p []byte) (int, error) {
	rem := (l.limit + 1) - l.read
	if rem <= 0 {
		l.overflow = true
		return 0, io.EOF
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.overflow = true
		excess := l.read - l.limit
		n -= int(excess)
		l.read = l.limit
		if n < 0 {
			n = 0
		}
		return n, io.EOF
	}
	return n, err
}

func parseXMPPStreamFeatures(r io.Reader, maxReadBytes int64) (out xmppFeatures) {
	if maxReadBytes <= 0 {
		maxReadBytes = maxXMPPReadBytes
	}
	lr := &xmppLimitReader{r: r, limit: maxReadBytes}
	dec := xml.NewDecoder(lr)
	dec.Strict = true
	dec.AutoClose = nil
	dec.Entity = nil

	defer func() {
		out.BytesRead = lr.read
	}()

	depth := 0
	tokens := 0
	xmlDeclSeen := false
	inFeatures := false
	inError := false
	inStartTLS := false
	inMechanisms := false
	inMechanism := false
	starttlsCount := 0
	mechanismsCount := 0
	seenMechs := make(map[string]bool)
	var mechBuf strings.Builder

	for {
		tok, err := dec.Token()
		if err != nil {
			if lr.overflow {
				out.Truncated = true
				out.FeaturesComplete = false
				out.ErrorCode = "response_exceeds_limit"
				return out
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				out.FeaturesComplete = false
				out.ErrorCode = "read_timeout"
				return out
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				out.FeaturesComplete = false
				if !out.ProtocolValid {
					if lr.read == 0 {
						out.ErrorCode = "empty_response"
					} else {
						out.ErrorCode = "not_xmpp_stream"
					}
				} else {
					out.ErrorCode = "truncated_xml"
				}
				return out
			}
			out.FeaturesComplete = false
			var synErr *xml.SyntaxError
			if errors.As(err, &synErr) {
				if !out.ProtocolValid {
					out.ErrorCode = "not_xmpp_stream"
				} else if strings.Contains(synErr.Msg, "unexpected EOF") {
					out.ErrorCode = "truncated_xml"
				} else {
					out.ErrorCode = "malformed_xml"
				}
				return out
			}
			out.ErrorCode = "read_error"
			return out
		}

		tokens++
		if tokens > maxXMPPTokens {
			out.Truncated = true
			out.FeaturesComplete = false
			out.ErrorCode = "token_limit_exceeded"
			return out
		}

		switch t := tok.(type) {
		case xml.Directive:
			out.FeaturesComplete = false
			out.ErrorCode = "xml_directive_forbidden"
			return out

		case xml.ProcInst:
			if depth == 0 && !xmlDeclSeen && t.Target == "xml" {
				xmlDeclSeen = true
				continue
			}
			out.FeaturesComplete = false
			out.ErrorCode = "xml_procinst_forbidden"
			return out

		case xml.Comment:
			continue

		case xml.CharData:
			if inMechanism && depth == 4 {
				if mechBuf.Len()+len(t) > maxXMPPMechanismLen {
					out.Contradictory = true
				} else {
					mechBuf.Write(t)
				}
				continue
			}
			if depth == 0 && !isXMPPWhitespace(t) {
				out.FeaturesComplete = false
				out.ErrorCode = "not_xmpp_stream"
				return out
			}

		case xml.StartElement:
			depth++
			if depth > maxXMPPDepth {
				out.Truncated = true
				out.FeaturesComplete = false
				out.ErrorCode = "depth_limit_exceeded"
				return out
			}

			if depth == 1 {
				if t.Name.Space != xmppStreamsNamespace || t.Name.Local != "stream" {
					out.FeaturesComplete = false
					out.ErrorCode = "not_xmpp_stream"
					return out
				}
				out.ProtocolValid = true
				for _, attr := range t.Attr {
					if attr.Name.Space == "" && attr.Name.Local == "xmlns" {
						switch attr.Value {
						case xmppClientNamespace:
							out.StreamRole = "c2s"
						case xmppServerNamespace:
							out.StreamRole = "s2s"
						}
					} else if attr.Name.Space == "" && attr.Name.Local == "version" {
						if isValidXMPPVersion(attr.Value) {
							out.StreamVersion = attr.Value
						}
					}
				}
				continue
			}

			if depth == 2 && !inFeatures && !inError {
				if t.Name.Space == xmppStreamsNamespace && t.Name.Local == "features" {
					inFeatures = true
					continue
				}
				if t.Name.Space == xmppStreamsNamespace && t.Name.Local == "error" {
					inError = true
					continue
				}
				out.FeaturesComplete = false
				out.ErrorCode = "unexpected_stream_element"
				return out
			}

			if inError {
				if depth == 3 && t.Name.Space == xmppErrorsNamespace && t.Name.Local != "text" && out.StreamError == "" {
					if isValidXMPPCondition(t.Name.Local) {
						out.StreamError = t.Name.Local
					}
				}
				continue
			}

			if inFeatures {
				switch depth {
				case 3:
					if t.Name.Space == xmppTLSNamespace && t.Name.Local == "starttls" {
						starttlsCount++
						if starttlsCount > 1 {
							out.Contradictory = true
						}
						out.StartTLSOffered = true
						inStartTLS = true
					} else if t.Name.Space == xmppSASLNamespace && t.Name.Local == "mechanisms" {
						mechanismsCount++
						if mechanismsCount > 1 {
							out.Contradictory = true
						}
						out.SASLMechanismsPresent = true
						inMechanisms = true
					}
				case 4:
					if inStartTLS && t.Name.Space == xmppTLSNamespace {
						switch t.Name.Local {
						case "required":
							out.StartTLSRequired = true
						case "optional":
							out.StartTLSOptional = true
						}
						if out.StartTLSRequired && out.StartTLSOptional {
							out.Contradictory = true
						}
					} else if inMechanisms && t.Name.Space == xmppSASLNamespace && t.Name.Local == "mechanism" {
						inMechanism = true
						mechBuf.Reset()
					}
				default:
					if inMechanism {
						out.Contradictory = true
					}
				}
			}

		case xml.EndElement:
			if inMechanism && depth == 4 {
				inMechanism = false
				mech := mechBuf.String()
				mechBuf.Reset()
				if !isValidXMPPMechanism(mech) {
					out.Contradictory = true
				} else if !seenMechs[mech] {
					if len(out.SASLMechanisms) >= maxXMPPMechanisms {
						out.Truncated = true
						out.FeaturesComplete = false
						out.ErrorCode = "mechanisms_limit_exceeded"
						return out
					}
					seenMechs[mech] = true
					out.SASLMechanisms = append(out.SASLMechanisms, mech)
				}
			} else if inStartTLS && depth == 3 {
				inStartTLS = false
			} else if inMechanisms && depth == 3 {
				inMechanisms = false
			}

			depth--
			if inFeatures && depth == 1 {
				out.FeaturesComplete = true
				return out
			}
			if inError && depth == 1 {
				out.FeaturesComplete = false
				out.ErrorCode = "stream_error"
				return out
			}
			if depth == 0 {
				out.FeaturesComplete = false
				out.ErrorCode = "stream_closed_before_features"
				return out
			}
		}
	}
}

func isXMPPWhitespace(b []byte) bool {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

func isValidXMPPVersion(v string) bool {
	if len(v) == 0 || len(v) > maxXMPPVersionLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}

func isValidXMPPCondition(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func isValidXMPPMechanism(mech string) bool {
	if len(mech) == 0 || len(mech) > maxXMPPMechanismLen {
		return false
	}
	for i := 0; i < len(mech); i++ {
		c := mech[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
