package selfcare

import (
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestFleetBadMatchesUnrelatedPeer(t *testing.T) {
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	updates := []Package{{Name: "openssl", From: "3.0.1", To: "3.0.2"}}
	peers := []protocol.Heartbeat{
		{
			Host:      "unrelated-host",
			Timestamp: now,
			Machine: &protocol.Machine{
				Bad: &protocol.Target{Packages: []string{"openssl 3.0.2"}},
			},
		},
		{
			Host:      "stale-host",
			Timestamp: now.Add(-10 * time.Minute),
			Machine: &protocol.Machine{
				Bad: &protocol.Target{Packages: []string{"openssl 3.0.2"}},
			},
		},
	}

	host, match, ok := FleetBad(updates, peers, "myhost", now)
	if !ok || host != "unrelated-host" || match != "openssl 3.0.2" {
		t.Fatalf("expected fleet bad match on unrelated-host/openssl 3.0.2, got %q %q %v", host, match, ok)
	}
	if _, _, ok := FleetBad(updates, peers[1:], "myhost", now); ok {
		t.Fatalf("expected stale peer not to trigger fleet regression hold")
	}
}
