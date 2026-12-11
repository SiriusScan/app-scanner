package nmap

import (
	"context"
	"slices"
	"sync"

	gonmap "github.com/lair-framework/go-nmap"
)

type hostInputKey struct{}

type hostInputCapture struct {
	requested []string
	mu        sync.Mutex
	inputs    map[string]any
}

// WithHostInputCapture enables extraction of the selected host measurements
// from this Nmap invocation. Each host has a separate context.
func WithHostInputCapture(ctx context.Context, requested []string) context.Context {
	return context.WithValue(ctx, hostInputKey{}, &hostInputCapture{requested: slices.Clone(requested)})
}

// MeasuredHostInputs returns the immutable measurements from this invocation.
func MeasuredHostInputs(ctx context.Context) map[string]any {
	capture, _ := ctx.Value(hostInputKey{}).(*hostInputCapture)
	if capture == nil {
		return nil
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.inputs
}

func captureHostInputs(ctx context.Context, xml string, host gonmap.Host) {
	if ctx == nil {
		return
	}
	capture, _ := ctx.Value(hostInputKey{}).(*hostInputCapture)
	if capture == nil {
		return
	}
	inputs := make(map[string]any)
	if slices.Contains(capture.requested, "port_states") {
		// go-nmap omits the named ports in compressed extrareasons.
		if states := parsePortStates(xml); states != nil {
			inputs["port_states"] = states
		}
	}
	if slices.Contains(capture.requested, "clock_samples") {
		if samples := measuredClockSamples(host); samples != nil {
			inputs["clock_samples"] = samples
		}
	}
	capture.mu.Lock()
	capture.inputs = inputs
	capture.mu.Unlock()
}
