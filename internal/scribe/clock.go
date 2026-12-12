package scribe

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdk "github.com/SiriusScan/scribe"
)

// clockOrigin establishes a process-local monotonic baseline at package init.
// Because Go's time.Time embeds a monotonic clock reading, time.Since uses the
// monotonic clock exclusively: elapsed deltas remain nonnegative across
// wall-clock or NTP steps, no Unix epoch timestamp is exposed inside the
// sandbox, and fractional milliseconds preserve sub-millisecond resolution
// across ordinary process lifetimes.
var clockOrigin = time.Now()

func millisFromDuration(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

// ClockMillis implements the "clock.millis" capability: a monotonic elapsed
// millisecond reading relative to a process-local baseline for Lua modules
// that need client-side latency measurement. Modules pair two calls around an
// exchange and subtract the readings; it takes no arguments and exposes no
// wall-clock epoch time inside the sandbox.
//
// The return value is float64 milliseconds derived from time.Since(clockOrigin)
// rather than integer milliseconds so sub-millisecond intervals can be
// resolved. Readings are monotonic (t1 >= t0), but consecutive calls can return
// equal values (delta == 0), so callers computing latency ratios must guard
// against zero denominators.
func ClockMillis(ctx context.Context, _ sdk.Target, args []any) (any, error) {
	if ctx == nil {
		return nil, errors.New("context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("%s takes no arguments", CapClockMillis)
	}
	return millisFromDuration(time.Since(clockOrigin)), nil
}
