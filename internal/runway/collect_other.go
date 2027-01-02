//go:build !linux

package runway

import (
	"context"
	"time"
)

// FallbackCollector provides read-only TLS certificate expiry checks on non-Linux hosts.
type FallbackCollector struct{}

// NewCollector returns the platform fallback collector.
func NewCollector() Collector {
	return FallbackCollector{}
}

func (FallbackCollector) Collect(ctx context.Context, _, tlsEndpoints, _ []string) (Snapshot, error) {
	now := time.Now().UTC()
	var snap Snapshot
	for _, ep := range tlsEndpoints {
		if err := ctx.Err(); err != nil {
			return snap, err
		}
		snap.Certs = append(snap.Certs, probeTLSCert(ctx, ep, now))
	}
	return snap, nil
}
