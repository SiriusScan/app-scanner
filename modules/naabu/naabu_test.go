package naabu

import (
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

func TestBuildNaabuOptionsEmptyPortRangeCoversTop1000AndExtraHTTPPorts(t *testing.T) {
	opts := buildNaabuOptions("127.0.0.1", ScanConfig{Retries: 2}, nil)
	if opts.Timeout != defaultNaabuTimeoutMs {
		t.Fatalf("Timeout = %v, want %d", opts.Timeout, defaultNaabuTimeoutMs)
	}
	if opts.TopPorts != "1000" {
		t.Fatalf("TopPorts = %q, want 1000", opts.TopPorts)
	}
	if opts.Ports != defaultExtraDiscoveryPorts {
		t.Fatalf("Ports = %q, want %q", opts.Ports, defaultExtraDiscoveryPorts)
	}
	parsed, err := runner.ParsePorts(&opts)
	if err != nil {
		t.Fatalf("ParsePorts failed: %v", err)
	}
	seen := make(map[int]bool, len(parsed))
	for _, p := range parsed {
		seen[p.Port] = true
	}
	for _, want := range []int{80, 443, 4443, 5985, 5986, 8080, 8172, 8443, 8530, 8531, 9443, 47001} {
		if !seen[want] {
			t.Errorf("default empty port_range did not include port %d", want)
		}
	}
}

func TestBuildNaabuOptionsExplicitPortRangePreserved(t *testing.T) {
	opts := buildNaabuOptions("127.0.0.1", ScanConfig{PortRange: "80,8530", Retries: 1}, nil)
	if opts.TopPorts != "" {
		t.Fatalf("TopPorts = %q, want empty when PortRange is set", opts.TopPorts)
	}
	if opts.Ports != "80,8530" {
		t.Fatalf("Ports = %q, want 80,8530", opts.Ports)
	}
}
