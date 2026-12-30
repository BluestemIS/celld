package warden_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/node"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

// guest is a container with a real node and a real executor. Its packages and its service are only pretended.
type guest struct {
	t        *testing.T
	w        *world
	dir      string
	well     atomic.Bool
	updates  atomic.Int32
	install  func() error
	mu       sync.Mutex // the Warden stops and starts the guest from goroutines of its own
	end      func()
	saved    []byte        // the state of the node in the snapshot
	patience time.Duration // for an answer of the Warden, 0 is the default
}

func (g *guest) IsActive(context.Context, string) (string, error) {
	if g.well.Load() {
		return "active", nil
	}
	return "failed", nil
}
func (g *guest) Restart(context.Context, string) error { return errors.New("does not start") }
func (g *guest) Update(context.Context) error          { g.updates.Add(1); return g.install() }

func (g *guest) scan(packages ...string) {
	s := fmt.Sprintf("patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required 0\npatch_updates_held 0\npatch_updates_pending %d\n",
		time.Now().Add(2*time.Second).Unix(), len(packages))
	for _, p := range packages {
		s += fmt.Sprintf("patch_package_update_available{package=%q,current=\"1\",available=\"2\",security=\"false\",held=\"false\"} 1\n", p)
	}
	if err := os.WriteFile(g.dir+"/scan", []byte(s), 0o600); err != nil {
		g.t.Fatal(err)
	}
}

func (g *guest) boot() {
	units := executor.Config{Host: "node1", Hypervisor: "hv2", BudgetFile: filepath.Join(g.dir, "exec", "budgets.json"),
		SelfUpdate: &executor.UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54"}, AllowUnits: []executor.UnitPolicy{{Name: "app.service"}}}
	_ = os.MkdirAll(g.dir+"/exec", 0o700)
	x := exectest.Start(g.t, units, g.w.env.connectAs(g.t, "node1", "execd", authority.Enforce), g, nil)
	c := node.New(node.Config{Host: "node1", Hypervisor: "hv2", PollIntervalSec: 1, LookaroundSec: 1, BudgetFile: g.dir + "/budgets.json", MetricsFile: g.dir + "/node.prom",
		Units:    []node.UnitConfig{{Name: "app.service"}},
		Undo:     node.UndoConfig{KeyFile: g.w.env.privKeys["node1"], TrustedKeysFile: g.w.env.trustFile, Wait: g.patience},
		SelfCare: selfcare.Config{ScanFile: g.dir + "/scan", StateFile: g.dir + "/care", WindowStart: "00:00", WindowEnd: "23:54", Act: true, Snapshot: true, LookSec: 1}}, g.w.env.connectAs(g.t, "node1", "serve", authority.Enforce), g, x)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Run(ctx) }()
	end := func() { cancel(); <-done }
	g.t.Cleanup(end)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.end = end
}

func (g *guest) stop() {
	g.mu.Lock()
	end := g.end
	g.mu.Unlock()
	end()
}

func (g *guest) care() string {
	data, _ := os.ReadFile(g.dir + "/care")
	return string(data)
}

func (g *guest) wait(what string, cond func() bool) {
	g.t.Helper()
	for end := time.Now().Add(45 * time.Second); !cond(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			s, why := state(g.w.dir, "node1")
			g.t.Fatalf("%s: not in time. Recovery %s (%s). Node: %s", what, s, why, g.care())
		}
	}
}

func newGuest(t *testing.T) *guest {
	t.Parallel()
	if n := time.Now(); n.Hour() >= 22 && n.Minute() >= 50 || n.Hour() == 23 {
		t.Skip("no update starts at the end of the window")
	}
	g := &guest{t: t, w: newWorld(t), dir: t.TempDir()}
	g.w.cfg.MaxRollbackSec, g.w.cfg.ConfirmSec = 3600, 20
	g.well.Store(true)
	g.scan("a", "b")
	g.w.fake.onCreate = func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.saved, _ = os.ReadFile(g.dir + "/care")
	}
	g.w.fake.onStop = func() { g.stop() }
	g.w.fake.onStart = func() {
		g.mu.Lock()
		saved := g.saved
		g.mu.Unlock()
		if err := os.WriteFile(g.dir+"/care", saved, 0o600); err != nil {
			t.Error(err)
		}
		g.well.Store(true)
		g.scan("a", "b")
		g.boot()
	}
	return g
}

func (g *guest) result(want string) func() bool {
	return func() bool { return strings.Contains(g.care(), `"result": "`+want+`"`) }
}

func (g *guest) settled() {
	g.t.Helper()
	g.wait("the Warden has closed the recovery and the node owes nothing", func() bool {
		s, _ := state(g.w.dir, "node1")
		return s == "closed" && !strings.Contains(g.care(), `"owed"`)
	})
}

func TestUpdateWithSnapshot(t *testing.T) {
	t.Run("good", func(t *testing.T) {
		g := newGuest(t)
		g.install = func() error { g.scan(); return nil }
		g.w.start()
		g.boot()
		g.wait("the update is good", g.result("ok"))
		g.settled()
		g.w.did(nothing)
	})
	t.Run("breaks a service", func(t *testing.T) {
		g := newGuest(t)
		g.install = func() error { g.well.Store(false); g.scan(); return nil }
		g.w.start()
		g.boot()
		g.wait("the host is back", g.result("failed"))
		if !strings.Contains(g.care(), "went back to its snapshot") || !g.well.Load() {
			t.Error(g.care())
		}
		g.settled()
		time.Sleep(3 * time.Second)
		if g.updates.Load() != 1 {
			t.Errorf("%d updates in a night", g.updates.Load())
		}
		g.w.did(once)
	})
	t.Run("half installed", func(t *testing.T) {
		g := newGuest(t)
		g.install = func() error { g.scan("b"); return errors.New("exit 1") }
		g.w.start()
		g.boot()
		g.wait("the host is back", func() bool { return strings.Contains(g.care(), "went back to its snapshot") })
		g.settled()
		g.w.did(once)
	})
	t.Run("nothing installed", func(t *testing.T) {
		g := newGuest(t)
		g.install = func() error { g.scan("a", "b"); return errors.New("no mirror") }
		g.w.start()
		g.boot()
		g.wait("failed", g.result("failed"))
		g.settled()
		g.w.did(nothing)
	})
	t.Run("the Warden refuses", func(t *testing.T) {
		g := newGuest(t)
		g.w.cfg.RollbackAllowlist = nil
		g.install = func() error { return nil }
		g.w.start()
		g.boot()
		time.Sleep(5 * time.Second)
		if g.updates.Load() != 0 || strings.Contains(g.care(), `"owed"`) {
			t.Errorf("%d updates without a snapshot. %s", g.updates.Load(), g.care())
		}
	})
	t.Run("the node is restarted during the update", func(t *testing.T) {
		g := newGuest(t)
		inside, goOn := make(chan struct{}), make(chan struct{})
		g.install = func() error { close(inside); <-goOn; g.scan(); return nil }
		g.w.start()
		g.boot()
		<-inside
		g.stop()
		close(goOn)
		time.Sleep(time.Second)
		g.boot()
		g.wait("the update is good", g.result("ok"))
		g.settled()
		g.w.did(nothing)
	})
}
