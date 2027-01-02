package node

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/BluestemIS/rhizod/internal/authority"
)

func TestDependencyProbeDebounce(t *testing.T) {
	ctx := context.Background()
	sys := &stubSys{state: "active"}
	c, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Units = nil
	c.cfg.Dependencies = []DependencyConfig{
		{Name: "dev:18123", ProbeURL: "http://dev.home.lan:18123/healthz"},
	}

	var mu sync.Mutex
	var got []string
	sub, err := c.nc.SubscribeAll("mesh.symptoms.>", func(msg *nats.Msg) {
		mu.Lock()
		got = append(got, msg.Subject)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Unsubscribe()
	if err := c.nc.Conn().Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	fails := false
	c.SetProbeFunc(func(context.Context, string, time.Duration) (int, error) {
		if fails {
			return 0, errors.New("timeout")
		}
		return 200, nil
	})

	tick := func(probeFails bool, want int, what string) {
		t.Helper()
		fails = probeFails
		c.Tick(ctx)
		if err := c.nc.Conn().Flush(); err != nil {
			t.Fatalf("flush: %v", err)
		}
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n != want {
			t.Fatalf("%s: %d symptoms published, want %d", what, n, want)
		}
	}

	tick(true, 0, "first miss")
	tick(true, 0, "second miss")
	tick(false, 0, "recovery resets counter")
	tick(true, 0, "first miss after recovery")
	tick(true, 0, "second miss after recovery")
	tick(true, 1, "third consecutive miss publishes")
	tick(true, 2, "fourth consecutive miss keeps publishing")
	tick(false, 2, "recovery stops publishing")
}
