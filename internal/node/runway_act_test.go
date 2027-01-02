package node

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/runway"
)

type fakeRunwayCaller struct {
	mu   sync.Mutex
	reqs []executor.Request
}

func (f *fakeRunwayCaller) Call(_ context.Context, req executor.Request) (executor.Response, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	return executor.Response{Status: "ok", Allowed: true}, nil
}

type fakeRunwayCollector struct {
	snap runway.Snapshot
}

func (c *fakeRunwayCollector) Collect(_ context.Context, _, _, _ []string) (runway.Snapshot, error) {
	return c.snap, nil
}

func TestRunwayProactiveCleanAndReload(t *testing.T) {
	t.Run("auto_clean fires in enforce and respects cooldown", func(t *testing.T) {
		caller := &fakeRunwayCaller{}
		col := &fakeRunwayCollector{}
		cfg := Config{
			Host:       "node1",
			BudgetFile: filepath.Join(t.TempDir(), "budgets.json"),
			Units:      []UnitConfig{{Name: "api.service"}},
			Runway: runway.Config{
				Enabled:                 true,
				IntervalSec:             60,
				MinWindowMinutes:        30,
				MinPoints:               6,
				WarnHours:               72,
				DiskPaths:               []string{"/"},
				AutoClean:               true,
				AutoCleanThresholdHours: 48,
				AutoCleanCooldownSec:    3600,
			},
		}
		n := &Node{
			cfg:    cfg,
			hands:  executor.Hands{Host: "node1", Caller: caller},
			runway: newRunwayKeeper(cfg, col),
		}
		base := time.Now().UTC().Add(-2 * time.Hour)
		for i := 0; i < 6; i++ {
			col.snap = runway.Snapshot{
				Disks: []runway.DiskSample{{Path: "/", BytesUsed: float64(700 + i*40), BytesTotal: 1000}},
			}
			_, _ = n.runway.Sample(context.Background(), base.Add(time.Duration(i*10)*time.Minute))
		}
		now := base.Add(60 * time.Minute)
		gate := authority.New("serve", authority.Enforce)
		n.maybeRunwayActWithGate(context.Background(), now, gate, false, false)
		if len(caller.reqs) != 1 || caller.reqs[0].Operation != executor.OpCleanEphemeral {
			t.Fatalf("expected 1 clean_ephemeral call, got %+v", caller.reqs)
		}
		// Cooldown suppresses immediate repeat.
		n.maybeRunwayActWithGate(context.Background(), now.Add(5*time.Minute), gate, false, false)
		if len(caller.reqs) != 1 {
			t.Fatalf("expected cooldown to suppress second call, got %d", len(caller.reqs))
		}
	})

	t.Run("observe mode never acts", func(t *testing.T) {
		caller := &fakeRunwayCaller{}
		col := &fakeRunwayCollector{}
		cfg := Config{
			Host:       "node1",
			BudgetFile: filepath.Join(t.TempDir(), "budgets.json"),
			Units:      []UnitConfig{{Name: "api.service"}},
			Runway: runway.Config{
				Enabled:                 true,
				IntervalSec:             60,
				MinWindowMinutes:        30,
				MinPoints:               6,
				WarnHours:               72,
				DiskPaths:               []string{"/"},
				AutoClean:               true,
				AutoCleanThresholdHours: 48,
			},
		}
		n := &Node{
			cfg:    cfg,
			hands:  executor.Hands{Host: "node1", Caller: caller},
			runway: newRunwayKeeper(cfg, col),
		}
		base := time.Now().UTC().Add(-2 * time.Hour)
		for i := 0; i < 6; i++ {
			col.snap = runway.Snapshot{
				Disks: []runway.DiskSample{{Path: "/", BytesUsed: float64(700 + i*40), BytesTotal: 1000}},
			}
			_, _ = n.runway.Sample(context.Background(), base.Add(time.Duration(i*10)*time.Minute))
		}
		n.maybeRunwayActWithGate(context.Background(), base.Add(60*time.Minute), authority.New("serve", authority.Observe), false, false)
		if len(caller.reqs) != 0 {
			t.Fatalf("observe mode must not call executor, got %+v", caller.reqs)
		}
	})

	t.Run("auto_reload allows emergency <=4h grace and checks allowlist", func(t *testing.T) {
		caller := &fakeRunwayCaller{}
		col := &fakeRunwayCollector{}
		cfg := Config{
			Host:       "node1",
			BudgetFile: filepath.Join(t.TempDir(), "budgets.json"),
			Units:      []UnitConfig{{Name: "api.service"}},
			Runway: runway.Config{
				Enabled:                  true,
				IntervalSec:              60,
				MinWindowMinutes:         30,
				MinPoints:                6,
				WarnHours:                72,
				AutoReload:               true,
				AutoReloadUnits:          []string{"api.service"},
				AutoReloadThresholdHours: 24,
				AutoReloadCooldownSec:    3600,
				UnitRSSLimitBytes:        4 * float64(1<<30),
			},
		}
		n := &Node{
			cfg:    cfg,
			hands:  executor.Hands{Host: "node1", Caller: caller},
			runway: newRunwayKeeper(cfg, col),
		}
		base := time.Now().UTC().Add(-2 * time.Hour)
		const gb = float64(1 << 30)
		// Rapid RSS leak heading toward limit in ~2h (inside <=4h grace).
		for i := 0; i < 6; i++ {
			col.snap = runway.Snapshot{
				Units: []runway.UnitSample{{Unit: "api.service", RSSBytes: (1.5 + float64(i)*0.25) * gb}},
			}
			_, _ = n.runway.Sample(context.Background(), base.Add(time.Duration(i*10)*time.Minute))
		}
		n.maybeRunwayActWithGate(context.Background(), base.Add(60*time.Minute), authority.New("serve", authority.Enforce), false, false)
		if len(caller.reqs) != 1 || caller.reqs[0].Operation != executor.OpReloadUnit {
			t.Fatalf("expected 1 reload_unit call, got %+v", caller.reqs)
		}
	})
}
