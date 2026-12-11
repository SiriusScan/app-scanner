package scribe

import (
	"fmt"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

// Measure scanner mapping independently of Lua execution and API transport.
func BenchmarkMapTypedResult(b *testing.B) {
	module := fixtureModule()
	data := map[string]any{"observations": strings.Repeat("a", 4096)}
	for _, count := range []int{0, 1, 16} {
		findings := make([]sdk.Finding, count)
		for i := range findings {
			findings[i] = sdk.Finding{ID: fmt.Sprintf("fixture-%d", i), Title: "Fixture",
				Severity: "low", Metadata: map[string]any{"days": i, "checked": true}}
		}
		result := completed(sdk.Unknown, data, findings...)
		b.Run(fmt.Sprintf("findings=%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if records := MapResult(module, result); len(records) != count {
					b.Fatalf("mapped %d findings, want %d", len(records), count)
				}
			}
		})
	}
}
