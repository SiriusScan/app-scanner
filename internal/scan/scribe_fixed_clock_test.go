package scan

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// lifecycleTestClock is past every retired 2027-01-01 calendar expiry, so the
// ended releases in the wire fixtures must still be reported.
const lifecycleTestClock = "2027-06-01T12:00:00Z"

// withObservedAt runs the real capability and replaces only the observed_at it
// stamped from time.Now.
func withObservedAt(clock string, fn sdk.Function) sdk.Function {
	return func(ctx context.Context, target sdk.Target, args []any) (any, error) {
		reply, err := fn(ctx, target, args)
		if fields, ok := reply.(map[string]any); ok && err == nil {
			if _, ok := fields["observed_at"]; !ok {
				return nil, errors.New("capability reply has no observed_at to fix")
			}
			fields["observed_at"] = clock
		}
		return reply, err
	}
}

// newFixedClockRunner returns a real runner whose named capability reports
// clock as its observation time. scribe.Options.Now reaches HTTP capabilities
// only, so the runner's private engine is swapped for one built the same way
// from the wrapped registry.
func newFixedClockRunner(t *testing.T, catalog *scribe.Catalog, capability, clock string) *scribe.Runner {
	t.Helper()
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(httpClient.Close)
	functions := scribe.Functions(httpClient)
	if functions[capability] == nil {
		t.Fatalf("scanner does not register %s", capability)
	}
	functions[capability] = withObservedAt(clock, functions[capability])
	runtime, err := lua54.NewNative(lua54.Options{Functions: functions})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{}, runtime)
	if err != nil {
		t.Fatal(err)
	}
	field := reflect.ValueOf(runner).Elem().FieldByName("engine")
	if !field.IsValid() || field.Type() != reflect.TypeOf(engine) {
		t.Fatal("scribe.Runner no longer holds its engine in the engine field")
	}
	reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Set(reflect.ValueOf(engine))
	return runner
}
