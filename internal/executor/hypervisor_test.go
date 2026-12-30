package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/hyper"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

type hyperMesh struct {
	*groupMesh
	brokers []string
}

func (m *hyperMesh) Brokers() ([][]string, error) { return [][]string{m.brokers, m.brokers}, nil }

type facts struct {
	mu sync.Mutex
	hyper.Facts
	ask func() // runs with each question
}

func (f *facts) Read(context.Context) hyper.Facts {
	if f.ask != nil {
		f.ask()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Facts
}

// hyperTest is the executor of hv1 (or of hv2), whose Warden has done its part.
type hyperTest struct {
	*restartTest
	host   string
	mesh   *hyperMesh
	facts  *facts
	warden *lease.Manager
	held   []*lease.Lease
}

func newHyperTest(t *testing.T, host string, mesh *hyperMesh) *hyperTest {
	t.Helper()
	r := newRestartTest(t)
	d := filepath.Dir(r.cfg.BudgetFile)
	guest := map[string]string{"hv1": "guest1", "hv2": "node1"}[host]
	if mesh == nil {
		mesh = &hyperMesh{groupMesh: r.mesh, brokers: []string{"rhizod-guest1", "rhizod-node1", "rhizod-node2"}}
		now := time.Now()
		mesh.beats = nil
		for h, hv := range map[string]string{"hv1": "hv1", "hv2": "hv2", "guest1": "hv1", "node1": "hv2", "node2": ""} {
			b := protocol.Heartbeat{Host: h, Hypervisor: hv, Healthy: true, Timestamp: now}
			if h == hv {
				b.Machine = &protocol.Machine{}
			}
			mesh.beats = append(mesh.beats, b)
		}
	}
	h := &hyperTest{restartTest: r, host: host, mesh: mesh, facts: &facts{Facts: hyper.Facts{BootID: "one", Boot: time.Now().Add(-time.Hour),
		Kernel: "k1", Next: "k2", Tools: "2.3", Loaded: "2.3", Modules: map[string]string{"k1": "2.3", "k2": "2.3"}, Pools: map[string]string{"default": "ONLINE"},
		Guests: []hyper.Guest{{Name: guest, Status: "Running", Autostart: "true"}, {Name: "app-" + host, Status: "Running"}, {Name: "backup-x", Status: "Stopped", Autostart: "false"}}}}}
	r.cfg.Host, r.cfg.Hypervisor = host, host
	r.cfg.SelfUpdate.Group = []string{"hv1", "hv2"}
	r.cfg.SelfUpdate.RestartDays = []string{strings.ToLower(time.Now().Weekday().String())}
	r.cfg.SelfUpdate.Hypervisor = &HypervisorPolicy{ListFile: filepath.Join(d, "list.json"), RecoveryDir: filepath.Join(d, "fence"), ReplicaPrefix: "backup-"}
	if err := os.MkdirAll(r.cfg.SelfUpdate.Hypervisor.RecoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.warden = lease.NewManager(mesh, lease.Config{Owner: host, Dir: r.cfg.SelfUpdate.Hypervisor.RecoveryDir})
	h.open()

	h.save(nil)
	h.hold()
	t.Cleanup(h.letGo)
	return h
}

func (h *hyperTest) open() {
	h.t.Helper()
	srv, err := Open(h.cfg, authority.New("execd", authority.Enforce), h.mesh, nil, h.act)
	if err != nil {
		h.t.Fatal(err)
	}
	srv.facts = h.facts
	h.Server = srv
}

func (h *hyperTest) view() hyper.View {
	return hyper.Look(h.mesh, h.host, "backup-", h.cfg.SelfUpdate.Hypervisor.RecoveryDir, h.cfg.SelfUpdate.Group)
}

// save writes the list, as the Warden does.
func (h *hyperTest) save(change func(*hyper.List)) {
	h.t.Helper()
	l := hyper.NewList(h.facts.Facts, h.view(), time.Now())
	if change != nil {
		change(&l)
	}
	if err := l.Save(h.cfg.SelfUpdate.Hypervisor.ListFile); err != nil {
		h.t.Fatal(err)
	}
}

func (h *hyperTest) hold() {
	h.t.Helper()
	for _, g := range h.view().Names(h.facts.Facts) {
		l, err := h.warden.Instance(h.host, g).For(hyper.LeaseTime).Acquire(context.Background(), hyper.Purpose)
		if err != nil {
			h.t.Fatal(err)
		}
		h.held = append(h.held, l)
	}
}

func (h *hyperTest) letGo() {
	for _, l := range h.held {
		l.Release()
	}
	h.held = nil
}

func (h *hyperTest) askFor(d time.Duration) Response {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return h.restartTest.Handle(ctx, PeerCred{UID: 1}, Request{SchemaVersion: 1, ActionID: protocol.NewIncidentID(), IncidentID: protocol.NewIncidentID(),
		Operation: OpRestartHost, ResourceID: "host:" + h.host + "/host:restart"})
}

func (h *hyperTest) beat(host string) *protocol.Heartbeat {
	for i := range h.mesh.beats {
		if h.mesh.beats[i].Host == host {
			return &h.mesh.beats[i]
		}
	}
	h.t.Fatal(host)
	return nil
}

func otherDay() []string {
	return []string{strings.ToLower(time.Now().AddDate(0, 0, 3).Weekday().String())}
}

// The executor does not believe the Warden: it asks everything again.
func TestHypervisorRefuses(t *testing.T) {
	guestLease := func(h *hyperTest, host string) {
		l, err := lease.NewManager(h.mesh, lease.Config{Owner: host, Dir: t.TempDir()}).Host(host, "").Acquire(context.Background(), "update of "+host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Release)
	}
	for name, c := range map[string]struct {
		reason, text string
		change       func(*hyperTest)
	}{
		"another day":   {"window", "on this day", func(h *hyperTest) { h.cfg.SelfUpdate.RestartDays = otherDay() }},
		"pools":         {hyper.Pools, "", func(h *hyperTest) { h.facts.PoolsIll = "pool: default" }},
		"no module":     {hyper.Kernel, "", func(h *hyperTest) { h.facts.Lacks = map[string][]string{"k2": {"module zfs"}} }},
		"not readable":  {hyper.Unknown, "guests", func(h *hyperTest) { h.facts.Unknown = []string{"guests: no answer"} }},
		"guest updates": {hyper.Guests, "update of guest guest1", func(h *hyperTest) { h.beat("guest1").Care = &protocol.Care{Update: "running"} }},
		"two brokers":   {hyper.Brokers, "", func(h *hyperTest) { h.mesh.brokers[2] = "rhizod-app-hv1"; h.save(nil) }},
		"peer restarts": {hyper.Peer, "", func(h *hyperTest) { h.beat("hv2").Machine.Asked = true }},
		"armed snapshot": {hyper.Recovery, "guest1", func(h *hyperTest) {
			_ = os.WriteFile(filepath.Join(h.cfg.SelfUpdate.Hypervisor.RecoveryDir, "recovery.guest1.json"), []byte("{}"), 0o600)
		}},
		"no list":               {hyper.Saved, "", func(h *hyperTest) { _ = os.Remove(h.cfg.SelfUpdate.Hypervisor.ListFile) }},
		"list of another start": {hyper.Saved, "", func(h *hyperTest) { h.save(func(l *hyper.List) { l.BootID = "zero" }) }},
		"list lacks a guest":    {hyper.Saved, "guest1", func(h *hyperTest) { h.save(func(l *hyper.List) { l.Guests = nil }) }},
		"guests not held":       {hyper.Guests, "does not hold guest", func(h *hyperTest) { h.letGo() }},
		"held for other work": {hyper.Guests, "does not hold guest guest1", func(h *hyperTest) {
			h.letGo()
			for g, purpose := range map[string]string{"guest1": "snapshot", "app-hv1": hyper.Purpose} {
				l, err := h.warden.Instance("hv1", g).Acquire(context.Background(), purpose)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(l.Release)
			}
		}},
		"broker elsewhere works": {hyper.Guests, "somebody works on node1", func(h *hyperTest) { guestLease(h, "node1") }},
		"the other has begun":    {DeniedLease, "hv2", func(h *hyperTest) { guestLease(h, "hv2") }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHyperTest(t, "hv1", nil)
			c.change(h)
			if got := h.askFor(time.Second); got.Status != "denied" || got.Reason != c.reason || !strings.Contains(got.Detail, c.text) || h.act.n.Load() != 0 {
				t.Errorf("%+v, %d restarts", got, h.act.n.Load())
			}
		})
	}
	h := newHyperTest(t, "hv1", nil)
	if got := h.askFor(200 * time.Millisecond); h.act.n.Load() != 1 {
		t.Fatalf("does not restart: %+v", got)
	}
}

// A guest begins its update at the very moment in which its hypervisor decides. The guest is of any release: it writes
// host.<guest> and then reads warden.<hypervisor>.<guest>.
func TestGuestAndHypervisorAtTheSameMoment(t *testing.T) {
	for i := range 40 {
		h := newHyperTest(t, "hv1", nil)
		h.letGo()
		guest := lease.NewManager(h.mesh, lease.Config{Owner: "guest1", Dir: t.TempDir()}).Host("guest1", "hv1")
		var up *lease.Lease
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i%8) * 200 * time.Microsecond)
			up, _ = guest.Acquire(context.Background(), "update")
		}()
		l, err := h.warden.Instance("hv1", "guest1").For(hyper.LeaseTime).Acquire(context.Background(), hyper.Purpose)
		if err == nil {
			h.held = append(h.held, l)
			if l, err = h.warden.Instance("hv1", "app-hv1").For(hyper.LeaseTime).Acquire(context.Background(), hyper.Purpose); err != nil {
				t.Fatal(err)
			}
			h.held = append(h.held, l)
		}
		h.askFor(100 * time.Millisecond)
		wg.Wait()
		if up != nil && h.act.n.Load() != 0 {
			t.Fatalf("round %d: the hypervisor goes down while the guest updates", i)
		}
		up.Release()
	}

	// The guest was a little earlier, and nothing but its lease shows it.
	h := newHyperTest(t, "hv1", nil)
	late := &protocol.LeaseRecord{}
	h.facts.ask = func() {
		if late != nil {
			late = nil
			l, err := lease.NewManager(h.mesh, lease.Config{Owner: "guest1", Dir: t.TempDir()}).Host("guest1", "").Acquire(context.Background(), "update by hand")
			if err != nil {
				t.Error(err)
			}
			t.Cleanup(l.Release)
		}
	}
	if got := h.askFor(200 * time.Millisecond); got.Status != "denied" || h.act.n.Load() != 0 {
		t.Errorf("%+v", got)
	}
}

func TestBothHypervisorsAskAtOnce(t *testing.T) {
	won := map[string]int{}
	for range 15 {
		a := newHyperTest(t, "hv1", nil)
		b := newHyperTest(t, "hv2", a.mesh)
		var wg sync.WaitGroup
		for _, h := range []*hyperTest{a, b} {
			wg.Add(1)
			go func() { defer wg.Done(); h.askFor(150 * time.Millisecond) }()
		}
		wg.Wait()
		if n := a.act.n.Load() + b.act.n.Load(); n > 1 {
			t.Fatal("both went down")
		}
		if a.act.n.Load() == 1 {
			won["hv1"]++
		} else if b.act.n.Load() == 1 {
			won["hv2"]++
		}
		if a.act.n.Load() == 1 { // and the second does not follow while the first is down
			if got := b.askFor(100 * time.Millisecond); b.act.n.Load() != 0 {
				t.Fatalf("%+v", got)
			}
		}
	}
	t.Log(won)
	// When both show that they are due, the first in the list goes, and the other waits for it.
	a := newHyperTest(t, "hv1", nil)
	b := newHyperTest(t, "hv2", a.mesh)
	a.beat("hv1").Care, a.beat("hv2").Care = &protocol.Care{Update: selfcare.Restarting}, &protocol.Care{Update: selfcare.Restarting}
	if got := b.askFor(100 * time.Millisecond); got.Reason != hyper.Peer || b.act.n.Load() != 0 {
		t.Errorf("%+v", got)
	}
	if got := a.askFor(100 * time.Millisecond); a.act.n.Load() != 1 {
		t.Errorf("nobody goes: %+v", got)
	}
}

func TestLeaseLastsForASlowShutdown(t *testing.T) {
	h := newHyperTest(t, "hv1", nil)
	h.askFor(100 * time.Millisecond)
	if h.act.n.Load() != 1 {
		t.Fatal("no restart")
	}
	for _, name := range []string{"host.hv1", "warden.hv1.guest1"} {
		data, _, _ := h.mesh.ReadLease(name)
		var rec protocol.LeaseRecord
		_ = json.Unmarshal(data, &rec)
		// The last renewal can be a third of the term ago when the shutdown begins.
		if left := time.Until(rec.ExpiresAt) - rec.TTL/3; rec.Released || left < hyper.DownTime-time.Minute {
			t.Errorf("%s: %s left, released %v", name, left, rec.Released)
		}
	}
	w := lease.Work{Op: OpRestartHost, Since: time.Now().Add(-hyper.DownTime - time.Minute)}
	if _, err := h.Settled(context.Background(), w); err == nil {
		t.Error("given up while Incus may still stop its guests")
	}
	if downTime(true) < 15*time.Minute || downTime(false) != restartTimeout {
		t.Error(downTime(true), downTime(false))
	}
}

// A host elsewhere with a broker, here node1, does not restart itself while hv1 goes down with another one. That one is a
// guest without a node, so nothing but the lease of hv1 shows it.
func TestBrokerElsewhereWaitsForTheHypervisor(t *testing.T) {
	h := newHyperTest(t, "hv1", nil)
	r := newRestartTest(t)
	r.mesh = h.mesh.groupMesh
	r.cfg.SelfUpdate.Group = []string{"node1", "node2"}
	r.open(authority.Enforce)
	if h.askFor(100 * time.Millisecond); h.act.n.Load() != 1 {
		t.Fatal("hv1 does not go down")
	}
	try := func() Response {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		return r.ask(ctx, nil)
	}
	if got := try(); got.Reason != "group" || !strings.Contains(got.Detail, "the hypervisor hv1 restarts") || r.act.n.Load() != 0 {
		t.Errorf("%+v", got)
	}
	h.beat("hv1").Machine = nil // a hypervisor without own_update stops nobody who was not stopped before
	if got := try(); r.act.n.Load() != 1 {
		t.Errorf("%+v", got)
	}
}

// partly is a mesh whose list of heartbeats lacks one that could not be read.
type partly struct{ *groupMesh }

func (p partly) ListHeartbeats() ([]protocol.Heartbeat, error) {
	l, err := p.groupMesh.ListHeartbeats()
	return l, errors.Join(err, errors.New("read hb.hv1: no answer"))
}

// The hypervisor that nobody could read may be the one that restarts at this moment.
func TestUnreadHypervisorKeepsTheHostUp(t *testing.T) {
	r := newRestartTest(t)
	r.mesh.beats = append(r.mesh.beats, protocol.Heartbeat{Host: "hv2", Healthy: true, Timestamp: time.Now(), Machine: &protocol.Machine{}})
	r.Server.mesh = partly{r.mesh}
	if got := r.ask(t.Context(), nil); got.Reason != "group" || !strings.Contains(got.Detail, "hb.hv1") || r.act.n.Load() != 0 {
		t.Errorf("%+v, %d restarts", got, r.act.n.Load())
	}
}

func TestBrokerAndHypervisorAtTheSameMoment(t *testing.T) {
	for i := range 20 {
		h := newHyperTest(t, "hv1", nil)
		r := newRestartTest(t)
		r.mesh = h.mesh.groupMesh
		r.open(authority.Enforce)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); h.askFor(100 * time.Millisecond) }()
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			r.ask(ctx, nil)
		}()
		wg.Wait()
		if h.act.n.Load()+r.act.n.Load() > 1 {
			t.Fatalf("round %d: two brokers go down", i)
		}
	}
}

func TestHypervisorPolicy(t *testing.T) {
	full := func() *UpdatePolicy {
		return &UpdatePolicy{WindowStart: "05:00", WindowEnd: "06:15", Restart: true, ScanFile: "/x", Group: []string{"hv1", "hv2"},
			RestartDays: []string{"tuesday"}, Hypervisor: &HypervisorPolicy{ListFile: "/l", RecoveryDir: "/r", ReplicaPrefix: "backup-"}}
	}
	for name, change := range map[string]func(*UpdatePolicy){
		"":                  func(*UpdatePolicy) {},
		"no days":           func(u *UpdatePolicy) { u.RestartDays = nil },
		"no such day":       func(u *UpdatePolicy) { u.RestartDays = []string{"someday"} },
		"no other":          func(u *UpdatePolicy) { u.Group = []string{"hv1"} },
		"no list":           func(u *UpdatePolicy) { u.Hypervisor.ListFile = "" },
		"no recoveries":     func(u *UpdatePolicy) { u.Hypervisor.RecoveryDir = "" },
		"prefix of nothing": func(u *UpdatePolicy) { u.Hypervisor.ReplicaPrefix = "" },
	} {
		u := full()
		change(u)
		if err := u.check("hv1"); (err == nil) != (name == "") {
			t.Errorf("%q: %v", name, err)
		}
	}
}
