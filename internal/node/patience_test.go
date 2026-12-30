package node

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
)

// A running unit may miss probes, a stopped one is restarted at once, and a unit that is only observed never.
func TestPatienceAndObservedUnits(t *testing.T) {
	ctx := context.Background()
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer web.Close()
	sys := &stubSys{state: "active"}
	c, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Units = c.cfg.Units[:1]
	u := &c.cfg.Units[0]
	u.ProbeURL, u.ProbeFailures, u.DependsOn = web.URL, 3, nil
	fails := false
	c.SetProbeFunc(func(context.Context, string, time.Duration) (int, error) {
		if fails {
			return 0, errors.New("too slow")
		}
		return 200, nil
	})
	tick := func(probeFails bool, want int, what string) {
		t.Helper()
		fails = probeFails
		c.Tick(ctx)
		sys.mu.Lock()
		defer sys.mu.Unlock()
		if sys.restarts != want {
			t.Fatalf("%s: %d restarts, want %d", what, sys.restarts, want)
		}
	}
	stop := func() { sys.mu.Lock(); sys.state = "failed"; sys.mu.Unlock() }

	tick(true, 0, "first miss")
	tick(true, 0, "second miss")
	tick(false, 0, "an answer")
	tick(true, 0, "first miss again")
	tick(true, 0, "second miss again")
	tick(true, 1, "third miss in a row")

	c2, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce) // no cooldown from before
	c2.cfg.Units = []UnitConfig{*u}
	c2.SetProbeFunc(c.probeFn)
	c = c2
	stop()
	tick(false, 2, "stopped")

	c4, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	c4.cfg.Units = []UnitConfig{*u}
	c4.SetProbeFunc(c.probeFn)
	c = c4
	for i, state := range []string{"deactivating", "activating", "active", "reloading", "activating", "activating"} {
		sys.mu.Lock()
		sys.state = state
		sys.mu.Unlock()
		want := 2
		if i == 5 {
			want = 3 // hangs
		}
		tick(false, want, state)
	}

	c3, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	c3.cfg.Units = []UnitConfig{*u}
	c3.cfg.Units[0].Observe = true
	c3.SetProbeFunc(c.probeFn)
	c = c3
	stop()
	for range 4 {
		tick(true, 3, "only observed")
	}
}
