package executor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

type groupMesh struct {
	fakePause
	*fakeLeaseStore
	beats []protocol.Heartbeat
	weak  error
	ask   func() // runs with each question for the group
}

func (*groupMesh) PublishRecord(string, journal.Record) error { return nil }
func (*groupMesh) Connected() bool                            { return true }
func (*groupMesh) ControlUsable() error                       { return nil }
func (m *groupMesh) FullStrength() error                      { return m.weak }
func (m *groupMesh) ListHeartbeats() ([]protocol.Heartbeat, error) {
	if m.ask != nil {
		m.ask()
	}
	return m.beats, nil
}

type rebooting struct {
	*fakeActuator
	n    atomic.Int32
	fail error
}

func (r *rebooting) RestartHost(context.Context) error { r.n.Add(1); return r.fail }

type restartTest struct {
	*Server
	t    *testing.T
	mesh *groupMesh
	act  *rebooting
	cfg  Config
}

func (r *restartTest) scan(age time.Duration, reboot int) {
	r.t.Helper()
	text := fmt.Sprintf("patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required %d\npatch_updates_pending 0\npatch_updates_held 0\n",
		time.Now().Add(-age).Unix(), reboot)
	if err := os.WriteFile(r.cfg.SelfUpdate.ScanFile, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *restartTest) open(mode authority.Mode) {
	r.t.Helper()
	srv, err := Open(r.cfg, authority.New("execd", mode), r.mesh, nil, r.act)
	if err != nil {
		r.t.Fatal(err)
	}
	r.Server = srv
}

func newRestartTest(t *testing.T) *restartTest {
	t.Helper()
	if n := time.Now(); n.Hour() == 23 && n.Minute() == 59 {
		t.Skip("the window of this test ends")
	}
	d := t.TempDir()
	r := &restartTest{t: t, act: &rebooting{fakeActuator: &fakeActuator{}},
		mesh: &groupMesh{fakeLeaseStore: newFakeLeaseStore(), beats: []protocol.Heartbeat{{Host: "node1", Healthy: true, Timestamp: time.Now()}, {Host: "node2", Healthy: true, Timestamp: time.Now()}}},
		cfg: Config{Host: "node1", Hypervisor: "hv2", AllowedUIDs: []uint32{1}, BudgetFile: filepath.Join(d, "budgets.json"),
			SelfUpdate: &UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54", Restart: true, ScanFile: filepath.Join(d, "scan"), Group: []string{"node1", "node2"}}}}
	r.scan(time.Minute, 1)
	r.open(authority.Enforce)
	return r
}

func (r *restartTest) ask(ctx context.Context, change func(*Request)) Response {
	req := Request{SchemaVersion: 1, ActionID: protocol.NewIncidentID(), IncidentID: protocol.NewIncidentID(), Operation: OpRestartHost, ResourceID: "host:node1/host:restart"}
	if change != nil {
		change(&req)
	}
	return r.Handle(ctx, PeerCred{UID: 1}, req)
}

// The node can ask for a restart whenever it likes. The executor finds out for itself whether there is a reason, and
// whether the others can do without this host.
func TestRestartHostRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		reason string
		change func(*restartTest)
		ask    func(*Request)
	}{
		"observing":         {"mode", func(r *restartTest) { r.open(authority.Observe) }, nil},
		"not configured":    {"allowlist", func(r *restartTest) { r.cfg.SelfUpdate.Restart = false }, nil},
		"no updates at all": {"allowlist", func(r *restartTest) { r.cfg.SelfUpdate = nil; r.open(authority.Enforce) }, nil},
		"another host":      {"resource", nil, func(q *Request) { q.ResourceID = "host:node2/host:restart" }},
		"with parameters":   {"params", nil, func(q *Request) { q.Params.Unit = "x.service" }},
		"window":            {"window", func(r *restartTest) { r.cfg.SelfUpdate.WindowStart, r.cfg.SelfUpdate.WindowEnd = closedWindow() }, nil},
		"paused":            {DeniedPaused, func(r *restartTest) { r.mesh.paused = true }, nil},
		"not needed":        {"not_needed", func(r *restartTest) { r.scan(time.Minute, 0) }, nil},
		"old scan":          {"scan", func(r *restartTest) { r.scan(4*time.Hour, 1) }, nil},
		"scan of tomorrow":  {"scan", func(r *restartTest) { r.scan(-time.Hour, 1) }, nil},
		"no scan":           {"scan", func(r *restartTest) { _ = os.Remove(r.cfg.SelfUpdate.ScanFile) }, nil},
		"broker missing":    {"group", func(r *restartTest) { r.mesh.weak = errors.New("broker node2 is away") }, nil},
		"peer silent":       {"group", func(r *restartTest) { r.mesh.beats[1].Timestamp = time.Now().Add(-3 * time.Minute) }, nil},
		"peer unknown":      {"group", func(r *restartTest) { r.mesh.beats = r.mesh.beats[:1] }, nil},
		"peer sick":         {"group", func(r *restartTest) { r.mesh.beats[1].Healthy = false }, nil},
		"peer restarting":   {"group", func(r *restartTest) { r.mesh.beats[1].Care = &protocol.Care{Update: "restarting"} }, nil},
		"peer went wrong":   {"group", func(r *restartTest) { r.mesh.beats[1].Care = &protocol.Care{Update: "failed"} }, nil},
	} {
		r := newRestartTest(t)
		if c.change != nil {
			c.change(r)
		}
		if got := r.ask(context.Background(), c.ask); got.Status != "denied" || got.Reason != c.reason || strings.Contains(got.Detail, "refused") || r.act.n.Load() != 0 {
			t.Errorf("%s: %+v, %d restarts", name, got, r.act.n.Load())
		}
		if name == "peer silent" {
			r.mesh.beats[1].Timestamp = time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			if got := r.ask(ctx, nil); r.act.n.Load() != 1 {
				t.Errorf("a refusal must not use up the restart of the day: %+v", got)
			}
			cancel()
		}
	}
	for _, u := range []UpdatePolicy{{Restart: true}, {Restart: true, ScanFile: "/x", Group: []string{"node2"}}} {
		u.WindowStart, u.WindowEnd = "00:00", "23:54"
		if _, err := NewServer(Config{Host: "node1", AllowedUIDs: []uint32{1}, SelfUpdate: &u}, Deps{}); err == nil {
			t.Errorf("accepted %+v", u)
		}
	}
}

func closedWindow() (string, string) {
	if time.Now().Hour() == 0 {
		return "12:00", "12:01"
	}
	return "00:00", "00:01"
}

// While the host is down, and until it is back, no other of the group gets its turn.
func TestRestartHostKeepsTheOthersUp(t *testing.T) {
	r := newRestartTest(t)
	other := lease.NewManager(r.mesh, lease.Config{Owner: "node2", Dir: t.TempDir()}).Down("node2", "", []string{"node1", "node2"})
	try := func() error {
		l, err := other.Acquire(context.Background(), "restart")
		l.Release()
		return err
	}
	if err := try(); err != nil {
		t.Fatal(err)
	}
	l, err := other.Acquire(context.Background(), "restart")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ask(context.Background(), nil); !strings.Contains(got.Detail, "somebody else works on it: node2") || r.act.n.Load() != 0 {
		t.Fatalf("both at once: %+v", got)
	}
	l.Release()

	ctx, cancel := context.WithCancel(context.Background())
	r.act.fail = nil
	done := make(chan Response, 1)
	go func() { done <- r.ask(ctx, nil) }()
	for end := time.Now().Add(5 * time.Second); r.act.n.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no restart")
		}
	}
	cancel() // systemd ends the executor
	if got := <-done; got.Status != "failed" {
		t.Errorf("%+v", got)
	}
	if err := try(); !errors.Is(err, lease.ErrBusy) {
		t.Fatalf("the other may go down while this host is down: %v", err)
	}
	r.open(authority.Enforce) // a new executor on the same start of the host
	r.reclaim()
	if err := try(); !errors.Is(err, lease.ErrBusy) {
		t.Fatalf("free although the host has not restarted: %v", err)
	}
	if got := r.ask(context.Background(), nil); r.act.n.Load() != 1 {
		t.Fatalf("a second restart: %+v", got)
	}
	bootTime = func() (time.Time, error) { return time.Now(), nil }
	t.Cleanup(func() { bootTime = selfcare.BootTime })
	r.open(authority.Enforce)
	r.reclaim()
	if err := try(); err != nil {
		t.Fatalf("the host is back: %v", err)
	}
	r.leases.Reconcile(context.Background(), "host.")
	text := ""
	_ = filepath.WalkDir(filepath.Dir(r.cfg.BudgetFile), func(p string, d fs.DirEntry, err error) error {
		data, _ := os.ReadFile(p)
		text += string(data)
		return err
	})
	if !strings.Contains(text, "the host has restarted") {
		t.Errorf("the journal does not say how it ended:\n%s", text)
	}
	if m := r.Metrics(); !strings.Contains(m, `rhizod_actions_broken_off{role="execd"} 0`) || !strings.Contains(m, `rhizod_actions_open{role="execd"} 0`) {
		t.Errorf("a good restart counts as broken off:\n%s", m)
	}
	if got := r.ask(context.Background(), nil); got.Reason != "scan" {
		t.Errorf("believes a scan from before the restart: %+v", got)
	}
	start := time.Now()
	bootTime = func() (time.Time, error) { return start.Add(-time.Hour), nil }
	if got := r.ask(context.Background(), nil); got.Reason != DeniedBudget {
		t.Errorf("twice a day: %+v", got)
	}
}

func TestRestartHostFails(t *testing.T) {
	r := newRestartTest(t)
	r.act.fail = errors.New("no bus")
	if got := r.ask(context.Background(), nil); got.Status != "failed" || !strings.Contains(got.Detail, "no bus") {
		t.Errorf("%+v", got)
	}
	// Something changes between the question and the lease.
	r = newRestartTest(t)
	n := 0
	r.mesh.ask = func() {
		if n++; n == 2 {
			r.mesh.beats[1].Healthy = false
		}
	}
	if got := r.ask(context.Background(), nil); got.Reason != "group" || strings.Contains(got.Detail, "refused") || n != 2 || r.act.n.Load() != 0 {
		t.Errorf("asked %d times: %+v", n, got)
	}
}

func TestHostThatStaysUpIsBrokenOff(t *testing.T) {
	r := newRestartTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.ask(ctx, nil)
	w := lease.Work{Op: OpRestartHost, Since: time.Now().Add(-time.Minute)}
	if _, err := r.Settled(context.Background(), w); err == nil {
		t.Error("settled although the host may still go down")
	}
	w.Since = time.Now().Add(-restartGivenUp - time.Minute)
	if s, err := r.Settled(context.Background(), w); err != nil || s == journal.HostRestarted {
		t.Errorf("%q %v", s, err)
	}
}
