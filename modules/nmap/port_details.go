package nmap

import (
	"context"
	"strings"
	"sync"

	"github.com/lair-framework/go-nmap"
)

// PortDetail carries per-port facts from nmap's XML that sirius.Port has no
// field for: the service tunnel (TLS) and the reported CPEs. They travel to
// the caller through a PortDetailSink on the scan context, so the go-api
// transport types stay unchanged and concurrent scans never share them.
type PortDetail struct {
	Port     int
	Protocol string
	Tunnel   string
	CPEs     []string
}

// TLS reports whether the endpoint speaks TLS: nmap's ssl tunnel, or a
// service name of https, https-* (https-alt), ssl/<proto>, or implicit-TLS mail
// protocols (smtps, submissions, imaps, pop3s).
func (d PortDetail) TLS(serviceName string) bool {
	name := strings.ToLower(strings.TrimSpace(serviceName))
	return strings.EqualFold(strings.TrimSpace(d.Tunnel), "ssl") || name == "https" ||
		strings.HasPrefix(name, "https-") || strings.HasPrefix(name, "ssl/") ||
		name == "smtps" || name == "submissions" || name == "imaps" || name == "pop3s"
}

// PortDetailSink receives the port details of the one nmap scan whose
// ScanConfig.Ctx carries it. It is safe for concurrent use.
type PortDetailSink struct {
	mu      sync.Mutex
	details []PortDetail
}

type portDetailSinkKey struct{}

// WithPortDetailSink returns a context whose nmap scan delivers its parsed
// port details to the returned sink. Each call gets its own sink, so two
// scans of the same IP (or anything else) can never swap facts.
func WithPortDetailSink(ctx context.Context) (context.Context, *PortDetailSink) {
	sink := &PortDetailSink{}
	return context.WithValue(ctx, portDetailSinkKey{}, sink), sink
}

// Details returns the details delivered so far (nil before the scan parsed).
func (s *PortDetailSink) Details() []PortDetail {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]PortDetail(nil), s.details...)
}

func (s *PortDetailSink) store(details []PortDetail) {
	s.mu.Lock()
	s.details = append([]PortDetail(nil), details...)
	s.mu.Unlock()
}

// deliverPortDetails hands details to the sink on ctx, if any.
func deliverPortDetails(ctx context.Context, details []PortDetail) {
	if ctx == nil {
		return
	}
	if sink, ok := ctx.Value(portDetailSinkKey{}).(*PortDetailSink); ok && sink != nil {
		sink.store(details)
	}
}

func portDetailFor(port nmap.Port) PortDetail {
	detail := PortDetail{Port: port.PortId, Protocol: strings.ToLower(strings.TrimSpace(port.Protocol)), Tunnel: strings.TrimSpace(port.Service.Tunnel)}
	for _, cpe := range port.Service.CPEs {
		if value := strings.TrimSpace(string(cpe)); value != "" {
			detail.CPEs = append(detail.CPEs, value)
		}
	}
	return detail
}
