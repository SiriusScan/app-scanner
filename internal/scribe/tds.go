package scribe

import (
	"context"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tdscap"
)

var tdsPreloginClient = mustNewTDSPreloginClient()

func mustNewTDSPreloginClient() *tdscap.Client {
	client, err := tdscap.New(tdscap.Options{
		Timeout:   defaultTCPTimeout,
		TLSConfig: scannerTLSConfig,
	})
	if err != nil {
		panic(err)
	}
	return client
}

// TDSPrelogin implements the "tds.prelogin" capability by delegating to
// Scribe's shared bounded tdscap implementation with Community's TCP timeout
// and permissive TLS configuration (for TDS 8.0 direct-TLS endpoints).
func TDSPrelogin(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return tdsPreloginClient.Function(ctx, target, args)
}
