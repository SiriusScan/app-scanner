package scribe

import (
	"context"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/vmwarecap"
)

var vmwareAboutClient = mustNewVMwareAboutClient()

func mustNewVMwareAboutClient() *vmwarecap.Client {
	client, err := vmwarecap.New(vmwarecap.Options{
		Timeout:   defaultHTTPTimeout,
		TLSConfig: scannerTLSConfig,
	})
	if err != nil {
		panic(err)
	}
	return client
}

// VMwareAbout implements the "vmware.about" capability by delegating to
// Scribe's shared bounded vmwarecap implementation with Community's HTTP
// timeout and permissive TLS configuration (for self-signed ESXi hostd certs).
func VMwareAbout(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return vmwareAboutClient.Function(ctx, target, args)
}
