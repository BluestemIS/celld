package node

import (
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/fleet"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestFleetBreakerAndWatchdogs(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	n := &Node{
		cfg:     Config{Host: "node1"},
		breaker: fleet.NewBreaker(fleet.BreakerConfig{Window: 15 * time.Minute, Cooldown: 10 * time.Minute, FleetMaxHosts: 3}),
	}

	// Breaker trips after 3 distinct hosts report relapse on db.service.
	for i, host := range []string{"h1", "h2", "h3"} {
		_, tripped := n.recordFleetAudit(protocol.AuditEvent{Event: "antibody_relapsed", Unit: "db.service", Host: host}, now.Add(time.Duration(i)*time.Second))
		if i < 2 && tripped {
			t.Fatalf("did not expect trip on host %s", host)
		}
		if i == 2 && !tripped {
			t.Fatal("expected breaker trip on 3rd distinct host")
		}
	}
	if _, open := n.breaker.IsOpen("relapsed", "db.service", now.Add(time.Minute)); !open {
		t.Fatal("expected breaker open")
	}

	// Peer watchdog emits one deduplicated peer_silent event per stale peer per 15m bucket.
	peers := []protocol.Heartbeat{
		{Host: "node1", Hypervisor: "hv1", Healthy: true, Timestamp: now},
		{Host: "node2", Hypervisor: "hv1", Healthy: true, Timestamp: now.Add(-120 * time.Second)},
		{Host: "node3", Hypervisor: "hv2", Healthy: true, Timestamp: now},
	}
	// Make node2 visible to AssignWatchdogs with a stale timestamp > 45s.
	evs := n.evaluatePeerWatchdogs(peers, now, true, 45*time.Second)
	for _, ev := range evs {
		if ev.Event != "peer_silent" {
			t.Fatalf("unexpected event %+v", ev)
		}
	}
	// Second call in same bucket emits zero duplicates.
	if dup := n.evaluatePeerWatchdogs(peers, now.Add(10*time.Second), true, 45*time.Second); len(dup) != 0 {
		t.Fatalf("expected zero duplicate peer_silent events, got %+v", dup)
	}
	// Unhealthy observer stays silent.
	if got := n.evaluatePeerWatchdogs(peers, now.Add(20*time.Minute), false, 45*time.Second); len(got) != 0 {
		t.Fatalf("unhealthy observer must not emit alerts, got %+v", got)
	}
}
