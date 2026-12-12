package scribe

import (
	"context"
	"fmt"
	"sync"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/smbcap"
)

const defaultSMBTimeout = 10 * time.Second

var (
	smbClientOnce sync.Once
	smbClient     *smbcap.Client
	smbClientErr  error
)

// SMBNegotiate implements the "smb.negotiate" capability by delegating directly
// to Scribe's shared capability/smbcap client with Community's deadline bound.
func SMBNegotiate(ctx context.Context, target sdk.Target, args []any) (any, error) {
	smbClientOnce.Do(func() {
		smbClient, smbClientErr = smbcap.New(smbcap.Options{
			Timeout: defaultSMBTimeout,
		})
	})
	if smbClientErr != nil {
		return nil, fmt.Errorf("initialize SMB capability: %w", smbClientErr)
	}
	return smbClient.Function(ctx, target, args)
}
