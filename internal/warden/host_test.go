package warden_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/hyper"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/selfcare"
	"github.com/BluestemIS/rhizod/internal/warden"
)

// hostSys is the machine under the Warden: its facts, and what systemd was told.
type hostSys struct {
	mu       sync.Mutex
	f        hyper.Facts
	reads    atomic.Int32
	reboots  atomic.Int32
	updates  atomic.Int32
	onReboot func()
}

func (h *hostSys) Read(context.Context) hyper.Facts {
	h.reads.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	f := h.f
	f.Guests = slices.Clone(f.Guests)
	return f
}
func (h *hostSys) change(c func(*hyper.Facts))                      { h.mu.Lock(); c(&h.f); h.mu.Unlock() }
func (h *hostSys) IsActive(context.Context, string) (string, error) { return "active", nil }
func (h *hostSys) Restart(context.Context, string) error            { return errors.New("no units here") }
func (h *hostSys) Update(context.Context) error                     { h.updates.Add(1); return nil }
func (h *hostSys) RestartHost(context.Context) error {
	h.reboots.Add(1)
	if h.onReboot != nil {
		h.onReboot()
	}
	return nil
}

type hostTest struct {
	t    *testing.T
	env  *testEnv
	nc   *nervous.Client // of the other hosts
	wnc  *nervous.Client
	sys  *hostSys
	fake *fakeIncus
	cfg  warden.Config
	boot atomic.Int64
	exec exectest.Exec
	stop context.CancelFunc

	mu    sync.Mutex
	beats map[string]*protocol.Heartbeat
}

// newHostTest is hv2 with the guest node1 and an app without a node. The only broker runs elsewhere. hv1 is well.
func newHostTest(t *testing.T, mode string) *hostTest {
	t.Helper()
	if n := time.Now(); n.Hour() == 23 {
		t.Skip("too late in the window of this test")
	}
	h := &hostTest{t: t, env: setupTestEnv(t, []string{"broker", "hv1", "hv2", "node1"}), fake: newFakeIncus(), sys: &hostSys{}, beats: map[string]*protocol.Heartbeat{}}
	h.wnc, h.nc = h.env.connect(t, "hv2"), h.env.connectAs(t, "hv1", "warden", authority.Enforce)
	h.sys.f = hyper.Facts{BootID: "one", Boot: time.Now().Add(-time.Hour), Kernel: "k1", Next: "k2", Tools: "2.3", Loaded: "2.3",
		Modules: map[string]string{"k1": "2.3", "k2": "2.3"}, Pools: map[string]string{"default": "ONLINE"},
		Guests: []hyper.Guest{{Name: "node1", Status: "Running", Autostart: "true"}, {Name: "app", Status: "Running"}, {Name: "backup-ca", Status: "Stopped", Autostart: "false"}}}
	h.boot.Store(time.Now().Add(-time.Hour).UnixNano())
	d := h.env.baseDir()
	h.cfg = warden.Config{PollIntervalSec: 1,
		SelfCare: selfcare.Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), WindowStart: "00:00", WindowEnd: "23:54", LookSec: 1,
			Group: []string{"hv1", "hv2"}, RestartDays: []string{strings.ToLower(time.Now().Weekday().String())},
			Boot: func() (time.Time, error) { return time.Unix(0, h.boot.Load()), nil }},
		OwnUpdate: &warden.OwnUpdate{Mode: mode, ExecutorSocket: filepath.Join(d, "none.sock"), ListFile: filepath.Join(d, "guests.json")}}
	for host, hv := range map[string]string{"hv1": "hv1", "node1": "hv2", "test-broker": ""} {
		h.beats[host] = &protocol.Heartbeat{Host: host, Hypervisor: hv, Healthy: true}
	}
	h.beats["hv1"].Machine = &protocol.Machine{Kernel: "k1"}
	h.say()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			h.say()
			time.Sleep(300 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	h.scan(1)
	return h
}

func (h *hostTest) say() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, b := range h.beats {
		b.Timestamp = time.Now()
		_ = h.nc.PublishHeartbeat(*b)
	}
}

func (h *hostTest) beat(host string, change func(*protocol.Heartbeat)) {
	h.mu.Lock()
	change(h.beats[host])
	h.mu.Unlock()
	h.say()
}

func (h *hostTest) scan(reboot int, updates ...string) {
	h.t.Helper()
	if err := os.WriteFile(h.cfg.SelfCare.ScanFile, []byte(scanText(reboot, updates...)), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// start runs the Warden, with an executor that sees the same machine.
func (h *hostTest) start() {
	h.t.Helper()
	d := h.env.baseDir()
	w := h.warden()
	if h.cfg.OwnUpdate != nil && h.cfg.OwnUpdate.Mode != warden.PlanOnly {
		h.exec = exectest.Start(h.t, executor.Config{Host: "hv2", Hypervisor: "hv2", BudgetFile: filepath.Join(h.t.TempDir(), "budgets.json"),
			SelfUpdate: &executor.UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54", Restart: h.cfg.OwnUpdate.Mode == warden.Restart, ScanFile: h.cfg.SelfCare.ScanFile,
				Group: h.cfg.SelfCare.Group, RestartDays: h.cfg.SelfCare.RestartDays,
				Hypervisor: &executor.HypervisorPolicy{ListFile: h.cfg.OwnUpdate.ListFile, RecoveryDir: lease.DirFor(d + "/budgets.json"), ReplicaPrefix: "backup-"}}},
			h.env.connectAs(h.t, "hv2", "execd", authority.Enforce), h.sys, nil)
		h.exec.Server.SetFacts(h.sys)
		w.SetHost(h.sys, h.exec.Client)
	} else if h.cfg.OwnUpdate != nil {
		w.SetHost(h.sys, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	h.stop = func() { cancel(); <-done }
	h.t.Cleanup(h.stop)
}

func (h *hostTest) warden() *warden.Warden {
	h.t.Helper()
	cfg := h.cfg
	cfg.Host, cfg.KeyFile, cfg.TrustedKeysFile = "hv2", h.env.privKeys["hv2"], h.env.trustFile
	d := h.env.baseDir()
	cfg.SeenFile, cfg.BudgetFile, cfg.MetricsFile = filepath.Join(d, "seen.log"), filepath.Join(d, "budgets.json"), filepath.Join(d, "rhizod_warden.prom")
	if cfg.OwnUpdate != nil {
		o := *cfg.OwnUpdate
		cfg.OwnUpdate = &o
	}
	w, err := warden.New(cfg, h.wnc, nil, h.fake)
	if err != nil {
		h.t.Fatal(err)
	}
	return w
}

func (h *hostTest) wait(what string, ok func() bool) {
	h.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			state, _ := os.ReadFile(h.cfg.SelfCare.StateFile)
			prom, _ := os.ReadFile(filepath.Join(h.env.baseDir(), "rhizod_warden.prom"))
			h.t.Fatalf("never: %s\n%s\n%s", what, state, prom)
		}
	}
}

func (h *hostTest) mine() (b protocol.Heartbeat) {
	l, _ := h.nc.ListHeartbeats()
	for _, x := range l {
		if x.Host == "hv2" {
			b = x
		}
	}
	return b
}

func (h *hostTest) update() string {
	if c := h.mine().Care; c != nil {
		return c.Update
	}
	return ""
}

// guest tries what an executor in node1 does before any change.
func (h *hostTest) guest() error {
	l, err := lease.NewManager(h.nc, lease.Config{Owner: "node1", Dir: h.t.TempDir()}).Host("node1", "hv2").Acquire(context.Background(), "update")
	l.Release()
	return err
}

// down is the shutdown of the host and its next start.
func (h *hostTest) down(kernel string) {
	h.t.Helper()
	h.stop()
	now := time.Now()
	h.boot.Store(now.UnixNano())
	h.sys.change(func(f *hyper.Facts) { f.BootID, f.Boot, f.Kernel = "two", now, kernel })
	h.scan(0)
}

func TestHypervisorRestartsItself(t *testing.T) {
	h := newHostTest(t, warden.Restart)
	h.start()
	h.wait("restart", func() bool { return h.sys.reboots.Load() == 1 })
	h.wait("the other one hears it", func() bool {
		m := h.mine().Machine
		return m != nil && m.Asked && slices.Equal(m.Guests, []string{"app", "node1"})
	})
	if err := h.guest(); !errors.Is(err, lease.ErrBusy) {
		t.Fatalf("the guest may begin an update while its hypervisor goes down: %v", err)
	}
	l, err := hyper.LoadList(h.cfg.OwnUpdate.ListFile)
	if err != nil || !slices.Equal(l.Guests, []string{"app", "node1"}) || !slices.Equal(l.Nodes, []string{"node1"}) || l.Kernel != "k2" || len(l.Leases) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	h.down("k2")
	if err := h.guest(); !errors.Is(err, lease.ErrBusy) {
		t.Fatalf("the lease ended with the Warden: %v", err)
	}
	// The guests are still starting.
	h.sys.change(func(f *hyper.Facts) { f.Guests[1].Status = "Stopped" })
	h.start()
	h.wait("check", func() bool { return h.update() == selfcare.Checking })
	h.wait("the guests are free again", func() bool { return h.guest() == nil })
	time.Sleep(4 * time.Second)
	if u := h.update(); u != selfcare.Checking {
		t.Fatalf("%s although app does not run", u)
	}
	h.sys.change(func(f *hyper.Facts) { f.Guests[1].Status = "Running" })
	h.scan(0)
	h.wait("end", func() bool { return h.update() == selfcare.OK })
	waitMetric(t, h.env, `rhizod_warden_own_update_bad{kind="restart"} 0`)
	if h.sys.reboots.Load() != 1 || len(h.fake.started)+len(h.fake.restarted)+len(h.fake.stopped)+len(h.fake.restored)+len(h.fake.createdSnaps) != 0 {
		t.Error("the Warden has touched a guest")
	}
}

// A guest does not come back. The Warden reports it, and neither restarts again nor repairs anything.
func TestHypervisorComesBackWrong(t *testing.T) {
	h := newHostTest(t, warden.Restart)
	h.start()
	h.wait("restart", func() bool { return h.sys.reboots.Load() == 1 })
	h.down("k2")
	h.sys.change(func(f *hyper.Facts) { f.Guests[1].Status = "Stopped" })
	h.start()
	h.scan(1) // and the scan would like another restart
	waitLong(t, "unhealthy", func() bool { return h.update() == selfcare.Unhealthy })
	waitMetric(t, h.env, `rhizod_warden_own_update_bad{kind="restart"} 1`)
	b := h.mine()
	if b.Machine == nil || b.Machine.Bad == nil || b.Machine.Bad.Kernel != "k2" || !strings.Contains(b.Machine.Bad.Detail, "guest app ran before") {
		t.Fatalf("%+v", b.Machine)
	}
	time.Sleep(3 * time.Second)
	if h.sys.reboots.Load() != 1 || h.sys.updates.Load() != 0 || len(h.fake.started)+len(h.fake.restarted) != 0 {
		t.Error("goes on although the restart went wrong")
	}
}

func waitLong(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(50 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

func TestHypervisorWaits(t *testing.T) {
	h := newHostTest(t, warden.Restart)
	h.beat("node1", func(b *protocol.Heartbeat) { b.Care = &protocol.Care{Update: selfcare.Running} })
	h.start()
	h.wait("due", func() bool { return h.update() == selfcare.Restarting })
	waitMetric(t, h.env, `rhizod_warden_restart_blocked{code="guests"} 1`)
	time.Sleep(3 * time.Second)
	if h.sys.reboots.Load() != 0 {
		t.Fatal("goes down during the update of a guest")
	}
	// The guest has begun, and only its lease shows it.
	l, err := lease.NewManager(h.nc, lease.Config{Owner: "node1", Dir: t.TempDir()}).Host("node1", "hv2").Acquire(context.Background(), "update")
	if err != nil {
		t.Fatal(err)
	}
	h.beat("node1", func(b *protocol.Heartbeat) { b.Care = nil })
	h.wait("nothing in the way", func() bool {
		prom, _ := os.ReadFile(filepath.Join(h.env.baseDir(), "rhizod_warden.prom"))
		return strings.Contains(string(prom), `rhizod_warden_restart_blocked{code="guests"} 0`)
	})
	time.Sleep(3 * time.Second)
	if h.sys.reboots.Load() != 0 {
		t.Fatal("goes down although the guest has its lease")
	}
	l.Release()
	h.wait("restart", func() bool { return h.sys.reboots.Load() == 1 })
}

// The executor says no: the guests get their leases back at once.
func TestRefusedRestartFreesTheGuests(t *testing.T) {
	h := newHostTest(t, warden.Restart)
	h.start()
	h.exec.Server.SetFacts(readerFunc(func() hyper.Facts { return hyper.Facts{Unknown: []string{"guests: no answer"}} }))
	h.wait("refusal", func() bool {
		state, _ := os.ReadFile(h.cfg.SelfCare.StateFile)
		return strings.Contains(string(state), `"restarting"`) && h.update() == selfcare.Restarting
	})
	time.Sleep(4 * time.Second)
	h.wait("free guests", func() bool { return h.guest() == nil })
	if h.sys.reboots.Load() != 0 {
		t.Error("restarted")
	}
}

type readerFunc func() hyper.Facts

func (f readerFunc) Read(context.Context) hyper.Facts { return f() }

func TestPackagesWaitForTheBackup(t *testing.T) {
	h := newHostTest(t, warden.Packages)
	h.sys.f.Backup = "guest-backup.service is at work"
	h.scan(1, "incus=1>2")
	h.start()
	h.wait("a look", func() bool { m := h.mine().Machine; return m != nil && len(m.Busy) == 1 })
	time.Sleep(2500 * time.Millisecond)
	if h.sys.updates.Load() != 0 {
		t.Fatal("installs during a backup")
	}
	h.sys.change(func(f *hyper.Facts) { f.Backup = "" })
	h.wait("update", func() bool { return h.sys.updates.Load() == 1 })
	h.wait("check", func() bool { return h.update() == selfcare.Checking })
	time.Sleep(1100 * time.Millisecond) // a scan has whole seconds
	h.scan(1)
	h.wait("end", func() bool { return h.update() == selfcare.OK })
	if h.sys.reboots.Load() != 0 {
		t.Error("restarts in the mode packages")
	}
}

func TestPlanOnlyDoesNothing(t *testing.T) {
	h := newHostTest(t, warden.PlanOnly)
	h.scan(1, "incus=1>2")
	h.start()
	waitMetric(t, h.env, `rhizod_warden_own_update_mode{mode="plan"} 1`)
	waitMetric(t, h.env, `rhizod_warden_restart_blocked{code="peer"} 0`)
	h.beat("hv1", func(b *protocol.Heartbeat) { b.Machine.Asked = true })
	waitMetric(t, h.env, `rhizod_warden_restart_blocked{code="peer"} 1`)
	if b := h.mine(); b.Machine == nil || b.Machine.Next != "k2" || b.Care != nil && b.Care.Update != "" {
		t.Errorf("%+v %+v", b.Machine, b.Care)
	}
	if h.sys.reboots.Load()+h.sys.updates.Load() != 0 {
		t.Error("acts")
	}
	if _, err := os.Stat(h.cfg.OwnUpdate.ListFile); err == nil {
		t.Error("writes a list")
	}
}

// Without own_update nothing is new: not in the heartbeat, not in the metrics, and nobody reads the host.
func TestWardenWithoutOwnUpdate(t *testing.T) {
	h := newHostTest(t, warden.PlanOnly)
	h.cfg.OwnUpdate = nil
	h.cfg.SelfCare.Act, h.cfg.SelfCare.Restart = true, true
	h.scan(1, "incus=1>2")
	h.start()
	h.wait("a plan", func() bool { return h.mine().Host == "hv2" })
	time.Sleep(2500 * time.Millisecond)
	prom, _ := os.ReadFile(filepath.Join(h.env.baseDir(), "rhizod_warden.prom"))
	if b := h.mine(); b.Machine != nil || b.Care != nil && b.Care.Update != "" || !b.Healthy || h.sys.reads.Load() != 0 {
		t.Errorf("%+v", b)
	}
	for _, m := range []string{"rhizod_warden_own_update", "rhizod_warden_restart_blocked"} {
		if strings.Contains(string(prom), m) {
			t.Errorf("has %s", m)
		}
	}
	if h.sys.reboots.Load()+h.sys.updates.Load() != 0 {
		t.Error("acts")
	}
}

func TestOwnUpdateSettings(t *testing.T) {
	h := newHostTest(t, warden.Restart)
	good := h.cfg
	for name, change := range map[string]func(*warden.Config){
		"":              func(*warden.Config) {},
		"no such mode":  func(c *warden.Config) { c.OwnUpdate.Mode = "yes" },
		"no scan":       func(c *warden.Config) { c.SelfCare.ScanFile = "" },
		"no state":      func(c *warden.Config) { c.SelfCare.StateFile = "" },
		"alone":         func(c *warden.Config) { c.SelfCare.Group = []string{"hv2"} },
		"not named":     func(c *warden.Config) { c.SelfCare.Group = []string{"hv1", "hv3"} },
		"no socket":     func(c *warden.Config) { c.OwnUpdate.ExecutorSocket = "" },
		"no list":       func(c *warden.Config) { c.OwnUpdate.ListFile = "" },
		"no days":       func(c *warden.Config) { c.SelfCare.RestartDays = nil },
		"no such day":   func(c *warden.Config) { c.SelfCare.RestartDays = []string{"x"} },
		"wrong window":  func(c *warden.Config) { c.SelfCare.WindowEnd = "00:00" },
		"with snapshot": func(c *warden.Config) { c.SelfCare.Snapshot = true },
	} {
		c := good
		o := *good.OwnUpdate
		c.OwnUpdate = &o
		c.Host, c.KeyFile, c.TrustedKeysFile, c.SeenFile = "hv2", h.env.privKeys["hv2"], h.env.trustFile, filepath.Join(t.TempDir(), "seen")
		c.BudgetFile = filepath.Join(t.TempDir(), "budgets.json")
		change(&c)
		if _, err := warden.New(c, h.wnc, nil, h.fake); (err == nil) != (name == "") {
			t.Errorf("%q: %v", name, err)
		}
	}
	c := good
	c.Host = "hv2"
	if _, err := warden.New(c, h.env.connectMode(t, "hv2", authority.Observe), nil, h.fake); err == nil {
		t.Error("an observing Warden takes the mode restart")
	}
}

func scanText(reboot int, updates ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required %d\n", time.Now().Unix(), reboot)
	for _, u := range updates {
		name, v, _ := strings.Cut(u, "=")
		from, to, _ := strings.Cut(v, ">")
		fmt.Fprintf(&b, "patch_package_update_available{package=%q,current=%q,available=%q,security=\"false\",repo=\"a\",held=\"false\"} 1\n", name, from, to)
	}
	fmt.Fprintf(&b, "patch_updates_pending %d\npatch_updates_held 0\n", len(updates))
	return b.String()
}
