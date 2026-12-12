package scribe

import (
	"context"
	"fmt"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/mailcap"
)

const defaultMailGreetingTimeout = 3 * time.Second

// mailCapabilitiesFn delegates mail.capabilities to Scribe's shared mailcap
// library configured with the scanner's permissive TLS policy and TCP deadline.
var mailCapabilitiesFn = mustNewMailCapabilities()

func mustNewMailCapabilities() sdk.Function {
	fn, err := mailcap.New(mailcap.Options{
		Timeout:         defaultTCPTimeout,
		GreetingTimeout: defaultMailGreetingTimeout,
		TLSConfig:       scannerTLSConfig(""),
	})
	if err != nil {
		panic(fmt.Sprintf("init mail.capabilities: %v", err))
	}
	return fn
}

// MailCapabilities implements the "mail.capabilities" capability by delegating
// framing and RFC parsing to github.com/SiriusScan/scribe/capability/mailcap
// with scannerTLSConfig and defaultTCPTimeout.
func MailCapabilities(ctx context.Context, target sdk.Target, args []any) (any, error) {
	return mailCapabilitiesFn(ctx, target, args)
}
