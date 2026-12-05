//go:build android

package platform

import (
	"context"
	"net"
	"time"
)

// PlatformDNSFallback indicates whether the Android pure-Go DNS fallback is active.
const PlatformDNSFallback = true

func init() {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return FallbackDialContext(ctx, dialer, network, address)
	}
}
