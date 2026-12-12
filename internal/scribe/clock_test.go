package scribe

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func TestMillisFromDuration(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want float64
	}{
		{0, 0},
		{time.Nanosecond, 0.000001},
		{1500 * time.Nanosecond, 0.0015},
		{250 * time.Microsecond, 0.25},
		{999 * time.Microsecond, 0.999},
		{time.Millisecond, 1},
		{1500 * time.Microsecond, 1.5},
	} {
		got := millisFromDuration(tc.d)
		if math.Abs(got-tc.want) > 1e-12 {
			t.Errorf("millisFromDuration(%v) = %.12f, want %.12f", tc.d, got, tc.want)
		}
	}
}

func TestClockMillisMonotonicAndGuards(t *testing.T) {
	first, err := ClockMillis(context.Background(), sdk.Target{}, nil)
	if err != nil {
		t.Fatalf("ClockMillis: %v", err)
	}
	firstMs, ok := first.(float64)
	if !ok {
		t.Fatalf("ClockMillis returned %T, want float64", first)
	}
	if math.IsNaN(firstMs) || math.IsInf(firstMs, 0) || firstMs < 0 || firstMs >= 1e12 {
		t.Fatalf("ClockMillis = %v, want finite non-negative elapsed millis (< 1e12)", firstMs)
	}

	time.Sleep(2 * time.Millisecond)

	second, err := ClockMillis(context.Background(), sdk.Target{}, nil)
	if err != nil {
		t.Fatalf("ClockMillis after sleep: %v", err)
	}
	secondMs, ok := second.(float64)
	if !ok {
		t.Fatalf("ClockMillis returned %T, want float64", second)
	}
	if math.IsNaN(secondMs) || math.IsInf(secondMs, 0) || secondMs <= firstMs {
		t.Fatalf("clock did not advance monotonically: %v then %v", firstMs, secondMs)
	}

	var nilCtx context.Context
	if _, ctxErr := ClockMillis(nilCtx, sdk.Target{}, nil); ctxErr == nil {
		t.Fatal("nil context accepted")
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, cancelErr := ClockMillis(canceledCtx, sdk.Target{}, nil); !errors.Is(cancelErr, context.Canceled) {
		t.Fatalf("canceled context err = %v, want context.Canceled", cancelErr)
	}

	if _, argErr := ClockMillis(context.Background(), sdk.Target{}, []any{"extra"}); argErr == nil {
		t.Fatal("unexpected argument accepted")
	}
}

func TestClockMillisConcurrent(t *testing.T) {
	const workers = 8
	const iterations = 64

	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			prev := -1.0
			for range iterations {
				val, err := ClockMillis(context.Background(), sdk.Target{}, nil)
				if err != nil {
					errs <- err.Error()
					return
				}
				curr, ok := val.(float64)
				if !ok || math.IsNaN(curr) || math.IsInf(curr, 0) || curr < 0 {
					errs <- "invalid clock.millis value"
					return
				}
				if curr < prev {
					errs <- "clock moved backward"
					return
				}
				prev = curr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func TestClockMillisViaLuaRuntimeAndGrants(t *testing.T) {
	client := newTestClient(t)
	rt, err := lua54.NewNative(lua54.Options{
		Functions: Functions(client),
	})
	if err != nil {
		t.Fatalf("NewNative: %v", err)
	}

	const probeScript = `return {
  api_version = 1,
  action = function()
    local t0 = sirius.call("clock.millis")
    local acc = 0
    for i = 1, 1000 do
      acc = acc + i
    end
    local t1 = sirius.call("clock.millis")
    assert(type(t0) == "number", "t0 must be number")
    assert(type(t1) == "number", "t1 must be number")
    assert(t0 >= 0, "t0 must be non-negative")
    assert(t1 >= t0, "t1 must not precede t0")
    return { verdict = "unknown", data = { t0 = t0, t1 = t1, delta = t1 - t0, acc = acc } }
  end
}`

	out, execErr := rt.Execute(context.Background(), sdk.Task{
		Script:       sdk.Script{ID: "clock-granted", Dialect: sdk.Sirius, Source: []byte(probeScript)},
		Target:       sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open"},
		Capabilities: []string{CapClockMillis},
	})
	if execErr != nil {
		t.Fatalf("Execute(granted): %v", execErr)
	}
	if out.Verdict != sdk.Unknown {
		t.Fatalf("granted verdict = %s, want unknown", out.Verdict)
	}
	data, ok := out.Data.(map[string]any)
	if !ok {
		t.Fatalf("granted data = %T, want map[string]any", out.Data)
	}
	delta, ok := data["delta"].(float64)
	if !ok || delta < 0 {
		t.Fatalf("granted delta = %#v, want non-negative float64", data["delta"])
	}

	// Lua pcall catches the immediate error inside the VM, but Scribe latches
	// capability denial separately and fails the execution on exit.
	const pcallScript = `return {
  api_version = 1,
  action = function()
    local ok, val = pcall(sirius.call, "clock.millis")
    return { verdict = "unknown", data = { ok = ok, val = val } }
  end
}`
	deniedOut, deniedErr := rt.Execute(context.Background(), sdk.Task{
		Script:       sdk.Script{ID: "clock-denied", Dialect: sdk.Sirius, Source: []byte(pcallScript)},
		Target:       sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open"},
		Capabilities: []string{},
	})
	var capErr *sdk.CapabilityDeniedError
	if !errors.As(deniedErr, &capErr) || capErr.Capability != CapClockMillis {
		t.Fatalf("Execute(denied) err = %v (out=%+v), want CapabilityDeniedError(%s)", deniedErr, deniedOut, CapClockMillis)
	}

	const extraArgScript = `return {
  api_version = 1,
  action = function()
    return { verdict = "unknown", data = { v = sirius.call("clock.millis", 1) } }
  end
}`
	_, extraErr := rt.Execute(context.Background(), sdk.Task{
		Script:       sdk.Script{ID: "clock-extra-arg", Dialect: sdk.Sirius, Source: []byte(extraArgScript)},
		Target:       sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open"},
		Capabilities: []string{CapClockMillis},
	})
	if extraErr == nil || !strings.Contains(extraErr.Error(), "takes no arguments") {
		t.Fatalf("Execute(extra arg) err = %v, want takes no arguments", extraErr)
	}
}

func TestClockMillisRunnerManifestGrant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	ip, port := endpoint(t, server)

	const mod = `return {
  api_version = 1,
  action = function()
    local t0 = sirius.call("clock.millis")
    local resp = sirius.call("http.get", "/")
    local t1 = sirius.call("clock.millis")
    assert(resp.status == 200, "expected 200")
    assert(type(t0) == "number" and type(t1) == "number" and t1 >= t0)
    return { verdict = "unknown", data = { delta = t1 - t0 } }
  end
}`
	repo := newFixtureRepo(t)
	repo.add("clock-manifest-fixture", mod, map[string]any{
		"capabilities": []string{CapHTTPGet, CapTCPExchange, CapClockMillis},
	})
	runner := newTestRunner(t, repo.catalog(nil), Options{})

	facts := HostFacts{
		IP:    ip,
		Ports: []PortFact{{Port: int(port), Protocol: "tcp", State: "open", Service: "http"}},
	}
	_, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"clock-manifest-fixture"}})
	if err != nil {
		t.Fatalf("RunForHost: %v", err)
	}
	if len(summary.Unsupported) != 0 {
		t.Fatalf("summary.Unsupported = %v, want empty", summary.Unsupported)
	}
	if summary.Completed != 1 || summary.Failed != 0 {
		t.Fatalf("summary = %+v, want Completed=1 Failed=0", summary)
	}
}
