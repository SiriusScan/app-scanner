package scribe

import (
	"context"
	"fmt"
	"sync"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/xmppcap"
)

const defaultXMPPTimeout = 10 * time.Second

var (
	xmppClientOnce sync.Once
	xmppClient     *xmppcap.Client
	xmppClientErr  error
)

// XMPPFeatures implements the "xmpp.features" capability by delegating to
// Scribe's shared capability/xmppcap client configured with Community's
// deadline and permissive scannerTLSConfig for direct-TLS endpoints.
func XMPPFeatures(ctx context.Context, target sdk.Target, args []any) (any, error) {
	xmppClientOnce.Do(func() {
		xmppClient, xmppClientErr = xmppcap.New(xmppcap.Options{
			Timeout:   defaultXMPPTimeout,
			TLSConfig: scannerTLSConfig(""),
		})
	})
	if xmppClientErr != nil {
		return nil, fmt.Errorf("initialize XMPP capability: %w", xmppClientErr)
	}
	return xmppClient.Function(ctx, target, args)
}
