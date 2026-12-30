package node

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
)

// The host of the upstream is down, so its node announces nothing. The unit is not restarted until the upstream answers.
func TestNoRestartWhileTheUpstreamDoesNotAnswer(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, _, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Dependencies = []DependencyConfig{
		{Name: "other:1", ProbeURL: "http://other"}, // down too, but the unit does not need it
		{Name: "node1:18123", ProbeURL: "http://node1"},
	}
	c.cfg.Units = []UnitConfig{{Name: "app.service", DependsOn: []string{"node1:18123"}}}
	c.cfg.LookaroundSec = 1
	var up atomic.Bool
	c.SetProbeFunc(func(_ context.Context, url string, _ time.Duration) (int, error) {
		if url == "http://node1" && up.Load() {
			return 200, nil
		}
		return 0, errors.New("conn refused")
	})

	for range 3 {
		c.Tick(context.Background())
		if s, _ := sys.IsActive(context.Background(), ""); s != "failed" {
			t.Fatal("restarted while the upstream was down")
		}
	}
	select {
	case a := <-audits:
		if a.Event != "inhibited" || a.IncidentID == "" {
			t.Fatalf("got %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no audit event")
	}
	select {
	case a := <-audits:
		t.Fatalf("one outage is reported once, got also %+v", a)
	case <-time.After(300 * time.Millisecond):
	}

	up.Store(true)
	c.Tick(context.Background())
	if s, _ := sys.IsActive(context.Background(), ""); s != "active" {
		t.Fatal("not restarted after the upstream came back")
	}
}

// The unit was unhealthy only because its upstream was. Both are back before the node acts on what it saw.
func TestNoRestartForAnOldReading(t *testing.T) {
	sys := &stubSys{state: "active"}
	c, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Dependencies = []DependencyConfig{{Name: "node1:18123", ProbeURL: "http://node1"}}
	c.cfg.Units = []UnitConfig{{Name: "app.service", ProbeURL: "http://app", DependsOn: []string{"node1:18123"}, StartLimitSec: 1}}
	c.cfg.LookaroundSec = 1
	for want, back := range []bool{true, false} { // 0 restarts, then 1
		looks := 0
		c.SetProbeFunc(func(_ context.Context, url string, _ time.Duration) (int, error) {
			if url == "http://app" {
				if looks++; looks == 1 || !back {
					return 503, errors.New("http 503")
				}
			}
			return 200, nil
		})
		n := sys.restarts
		c.Tick(context.Background())
		if got := sys.restarts - n; got != want {
			t.Errorf("healthy again %v: %d restarts, want %d", back, got, want)
		}
	}
}
