package node

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// TestFanoutInhibition verifies:
// - 8 dependent units behind one failed upstream are inhibited with zero restart churn.
// - 1 unrelated failed unit (demo-db.service) still recovers via executor (reflex_ok).
// - Clearing/expiring the inhibit stops suppressing dependent units.
func TestFanoutInhibition(t *testing.T) {
	const numDependents = 8
	units := make([]UnitConfig, 0, numDependents+1)
	for i := 1; i <= numDependents; i++ {
		units = append(units, UnitConfig{Name: fmt.Sprintf("dep-%d.service", i), DependsOn: []string{"db1:9000"}})
	}
	units = append(units, UnitConfig{Name: "demo-db.service"})
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Dependencies = []DependencyConfig{{Name: "db1:9000", ProbeURL: "http://127.0.0.1:1"}}
	c.cfg.Units = units
	c.cfg.LookaroundSec = 1
	c.SetProbeFunc(func(_ context.Context, _ string, _ time.Duration) (int, error) {
		return 0, fmt.Errorf("conn refused")
	})

	upstreamIncID := protocol.NewIncidentID()
	if err := nc.SetInhibit(protocol.Inhibit{
		IncidentID: upstreamIncID,
		Upstream:   "db1:9000",
		OwnerHost:  "db1",
		Reason:     "planned maintenance",
		TTLSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}

	// First tick: all 8 dependents inhibited, independent unit restarted and recovered.
	c.Tick(context.Background())

	sys.mu.Lock()
	restarts := sys.restarts
	sys.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("expected exactly 1 restart (independent demo-db.service), got %d", restarts)
	}

	// Drain audits and verify all 8 inhibited events joined upstreamIncID and demo-db.service got reflex_ok.
	inhibitedSeen := map[string]bool{}
	reflexOK := false
	deadline := time.After(2 * time.Second)
drain:
	for len(inhibitedSeen) < numDependents || !reflexOK {
		select {
		case a := <-audits:
			if a.Event == "inhibited" {
				if a.IncidentID != upstreamIncID {
					t.Fatalf("inhibited %s joined %q, want %q", a.Unit, a.IncidentID, upstreamIncID)
				}
				inhibitedSeen[a.Unit] = true
			}
			if a.Event == "reflex_ok" && a.Unit == "demo-db.service" {
				reflexOK = true
			}
		case <-deadline:
			break drain
		}
	}
	if !reflexOK {
		t.Fatal("expected independent demo-db.service to emit reflex_ok")
	}
	if len(inhibitedSeen) != numDependents {
		t.Fatalf("expected %d inhibited audit events, got %d (%v)", numDependents, len(inhibitedSeen), inhibitedSeen)
	}

	// Clear the inhibit (simulating expiry/recovery of upstream): next tick must no longer emit inhibited.
	if err := nc.ClearInhibit("db1:9000", "db1", upstreamIncID); err != nil {
		t.Fatal(err)
	}
	c.Tick(context.Background())

	postClear := time.After(500 * time.Millisecond)
drainPost:
	for {
		select {
		case a := <-audits:
			if a.Event == "inhibited" {
				t.Fatalf("unexpected inhibited event after clear: %+v", a)
			}
		case <-postClear:
			break drainPost
		}
	}
}
