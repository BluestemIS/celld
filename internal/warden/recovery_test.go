package warden_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
)

type world struct {
	t         *testing.T
	env       *testEnv
	dnc, wnc  *nervous.Client
	fake      *fakeIncus
	cfg       warden.Config
	stop      context.CancelFunc
	dir       string
	stopBeats func()
}

func newWorld(t *testing.T) *world { return newWorldOf(t, "node1") }

func newWorldOf(t *testing.T, guest string) *world {
	env := setupTestEnv(t, []string{"broker", "hv2", guest})
	w := &world{t: t, env: env, dnc: env.connect(t, guest), wnc: env.connect(t, "hv2"), fake: newFakeIncus(), stopBeats: func() {}}
	w.dir = lease.DirFor(filepath.Join(env.baseDir(), "budgets.json"))
	w.fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container", Config: map[string]string{"volatile.uuid": "one"}}
	w.cfg = warden.Config{RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1, MaxRollbackSec: 60, PollIntervalSec: 1, ConfirmSec: 3, RestoreGraceSec: 8}
	return w
}

func (w *world) start() *world { w.stop = startWarden(w.t, w.env, w.wnc, w.cfg, w.fake); return w }

func (w *world) ask(id string, after int) warden.SnapshotGrant {
	w.t.Helper()
	return sendSnapshotReq(w.t, w.dnc, w.env, leaseReq(id, after))
}

func (w *world) granted(id string, after int) *world {
	w.t.Helper()
	if g := w.ask(id, after); !g.Approved || g.State != warden.Armed || !g.RestoreUntil.After(g.ExpiresAt) {
		w.t.Fatalf("%+v", g)
	}
	return w
}

func (w *world) say(id string, healthy bool) {
	w.t.Helper()
	publish(w.t, w.dnc, w.env.seal(w.t, "node1", envelope.BootVerified, warden.BootVerifiedSubject("node1"),
		warden.BootVerified{RequestID: id, Host: "node1", Hypervisor: "hv2", Instance: "node1", Healthy: healthy, Timestamp: time.Now().UTC()}))
}

// beats makes the guest send heartbeats.
func (w *world) beats(host string, healthy bool) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = w.dnc.PublishHeartbeat(protocol.Heartbeat{Host: host, Healthy: healthy})
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()
	before := w.stopBeats
	w.stopBeats = func() { before(); close(stop); <-done }
	w.t.Cleanup(func() { w.stopBeats(); w.stopBeats = func() {} })
}

func last(dir, instance string) (r warden.Recovery) {
	data, _ := os.ReadFile(filepath.Join(dir, "recovered."+instance+".json"))
	_ = json.Unmarshal(data, &r)
	return r
}

func state(dir, instance string) (state, why string) {
	r := last(dir, instance)
	state = "none"
	if len(r.History) > 0 {
		state = "closed"
	}
	for _, o := range warden.ListRecoveries(dir) {
		if o.Instance == instance {
			r, state = o, o.State
		}
	}
	if n := len(r.History); n > 0 {
		why = r.History[n-1].Why
	}
	return state, why
}

func until(t *testing.T, dir, instance, want, reason string) {
	t.Helper()
	var st, why string
	for end := time.Now().Add(25 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if st, why = state(dir, instance); st == want && strings.Contains(why, reason) {
			return
		}
		if st == warden.Frozen && want != warden.Frozen {
			break
		}
	}
	t.Fatalf("%s is %s (%s), want %s (%s)", instance, st, why, want, reason)
}

func (w *world) until(want, reason string) { w.t.Helper(); until(w.t, w.dir, "node1", want, reason) }

func (w *world) did(want string) {
	w.t.Helper()
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	got := fmt.Sprintf("stop %d restore %d start %d", len(w.fake.stopped), len(w.fake.restored), len(w.fake.started))
	if got != want {
		w.t.Fatalf("did %s, want %s", got, want)
	}
}

const (
	nothing = "stop 0 restore 0 start 0"
	once    = "stop 1 restore 1 start 1"
)

func TestRollbackNeedsConfirmation(t *testing.T) {
	t.Parallel()
	w := newWorld(t).start().granted("r1", 1)
	w.until(warden.Confirming, "")
	w.did(once)
	w.until(warden.Frozen, "no healthy heartbeat")
	waitMetric(t, w.env, `rhizod_warden_recoveries{state="frozen"} 1`)
	waitMetric(t, w.env, "rhizod_warden_armed_rollbacks 1")
	if g := w.ask("r2", 1); g.Approved {
		t.Fatal("new snapshot of a frozen guest")
	}
	if _, err := warden.Resolve(w.dir, "node1", "looked at it"); err != nil {
		t.Fatal(err)
	}
	w.beats("node1", true)
	w.granted("r3", 1).until("closed", "healthy after the rollback")
	w.did("stop 2 restore 2 start 2")
	if _, err := warden.Resolve(w.dir, "node1", "again"); err == nil {
		t.Fatal("resolved twice")
	}
}

func TestReports(t *testing.T) {
	for name, c := range map[string]struct {
		reports []bool
		beats   bool
		state   string
		why     string
		did     string
	}{
		"healthy":               {[]bool{true}, true, "closed", "no rollback", nothing},
		"healthy, no heartbeat": {[]bool{true}, false, warden.Frozen, "no healthy heartbeat", nothing},
		"unhealthy":             {[]bool{false}, true, "closed", "after the rollback", once},
		"changes its mind":      {[]bool{true, false}, false, warden.Frozen, "conflict", nothing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).start()
			if c.beats {
				w.beats("node1", true)
			}
			w.granted("r1", 30)
			for _, healthy := range c.reports {
				w.say("r1", healthy)
				time.Sleep(300 * time.Millisecond)
			}
			w.until(c.state, c.why)
			w.did(c.did)
		})
	}
}

// The Warden is away for a moment. The deadline stays, and a guest whose report can be lost is not rolled back.
func TestRestartWhileArmed(t *testing.T) {
	t.Run("deadline stays", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).start().granted("r1", 6)
		begin := time.Now()
		w.stop()
		time.Sleep(time.Second)
		w.start()
		w.until(warden.Confirming, "rolled back")
		if d := time.Since(begin); d < 5*time.Second || d > 10*time.Second {
			t.Fatal("rolled back after", d)
		}
		w.did(once)
	})
	t.Run("deadline passed", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).start().granted("r1", 2)
		w.stop()
		w.say("r1", true) // nobody hears it
		time.Sleep(2100 * time.Millisecond)
		w.start()
		w.until(warden.Frozen, "did not listen")
		w.did(nothing)
	})
	t.Run("report repeated", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).start().granted("r1", 20)
		w.beats("node1", true)
		w.stop()
		w.say("r1", true)
		w.start()
		w.say("r1", true)
		w.until("closed", "no rollback")
		w.did(nothing)
	})
}

// The hypervisor itself was restarted. Not parallel, because it changes the clock of the package.
func TestRestartOfTheHypervisor(t *testing.T) {
	w := newWorld(t).start().granted("r1", 30)
	w.stop()
	defer warden.SetBoot("another")()
	w.start()
	w.until(warden.Frozen, "hypervisor was restarted")
	w.did(nothing)
}

// Obstacles at the deadline, alone and one after the other.
func TestObstacles(t *testing.T) {
	pause := func(w *world) {
		if err := w.env.sw.Pause(w.dnc, "node1"); err != nil {
			w.t.Error(err)
		}
	}
	release := func(w *world) {
		if err := w.env.sw.Release(w.dnc, "node1"); err != nil {
			w.t.Error(err)
		}
	}
	change := func(fn func(i *warden.InstanceInfo)) func(w *world) {
		return func(w *world) {
			w.fake.mu.Lock()
			defer w.fake.mu.Unlock()
			i := w.fake.instances["node1"]
			fn(&i)
			w.fake.instances["node1"] = i
		}
	}
	backup := func(on bool) func(w *world) {
		return func(w *world) { w.fake.mu.Lock(); w.fake.backupActive = on; w.fake.mu.Unlock() }
	}
	for name, c := range map[string]struct {
		before func(w *world) // the deadline
		after  func(w *world)
		state  string
		why    string
		did    string
	}{
		"paused, released":       {pause, release, warden.Confirming, "rolled back", once},
		"paused for too long":    {pause, nil, warden.Frozen, "permission to roll back has expired", nothing},
		"paused, guest recovers": {pause, func(w *world) { w.beats("node1", true); time.Sleep(time.Second); release(w) }, warden.Frozen, "healthy after the delay", nothing},
		"paused, stopped with a late heartbeat": {pause, func(w *world) {
			_ = w.dnc.PublishHeartbeat(protocol.Heartbeat{Host: "node1", Healthy: true})
			change(func(i *warden.InstanceInfo) { i.Status = "Stopped" })(w)
			release(w)
		}, warden.Confirming, "rolled back", once},
		"paused, late report": {pause, func(w *world) { w.say("r1", true) }, warden.Frozen, "late or in conflict", nothing},
		"backup":              {backup(true), backup(false), warden.Confirming, "rolled back", once},
		"incomplete for a moment": {change(func(i *warden.InstanceInfo) { i.Status, i.Config = "Error", nil }),
			change(func(i *warden.InstanceInfo) {
				i.Status, i.Config = "Running", map[string]string{"volatile.uuid": "one"}
			}),
			warden.Confirming, "rolled back", once},
		"another guest": {change(func(i *warden.InstanceInfo) { i.Config = map[string]string{"volatile.uuid": "two"} }), nil, warden.Frozen, "another guest", nothing},
		"snapshot gone": {change(func(i *warden.InstanceInfo) { i.Snapshots = nil }), nil, warden.Frozen, "gone or was replaced", nothing},
		"newer snapshot": {change(func(i *warden.InstanceInfo) {
			i.Snapshots = append(i.Snapshots, warden.SnapshotInfo{Name: "nightly", CreatedAt: time.Now()})
		}), nil, warden.Frozen, "nightly is newer", nothing},
		"brokers lost": {func(w *world) { w.env.cleanup() }, nil, warden.Frozen, "did not listen", nothing},
		"restore fails": {func(w *world) { w.fake.mu.Lock(); w.fake.failRestore = errors.New("zfs says no"); w.fake.mu.Unlock() }, nil,
			warden.Frozen, "zfs says no", "stop 1 restore 0 start 0"},
		"stop fails": {func(w *world) { w.fake.mu.Lock(); w.fake.failStop = errors.New("hangs"); w.fake.mu.Unlock() }, nil,
			warden.Frozen, "hangs", nothing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.cfg.RestoreGraceSec = 5
			w.start().granted("r1", 2)
			c.before(w)
			if c.after != nil {
				w.until(warden.Due, "blocked")
				w.did(nothing)
				c.after(w)
			}
			w.until(c.state, c.why)
			w.did(c.did)
		})
	}
}

// Nothing is done that cannot be written down, and the obligation is not lost.
func TestRecoveryNotWritable(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root may write everywhere")
	}
	w := newWorld(t).start()
	if err := os.MkdirAll(w.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	readOnly := func(on bool) {
		mode := os.FileMode(0o750)
		if on {
			mode = 0o500
		}
		if err := os.Chmod(w.dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	defer readOnly(false)
	readOnly(true)
	if g := w.ask("r0", 1); g.Approved || len(w.fake.createdSnaps) != 0 {
		t.Fatal("snapshot without a record", g)
	}
	readOnly(false)
	w.granted("r1", 2)
	readOnly(true)
	time.Sleep(3 * time.Second)
	w.did(nothing)
	readOnly(false)
	w.until(warden.Confirming, "rolled back")
	w.did(once)

	// A healthy report that could not be written down must not end in a rollback.
	w = newWorld(t).start().granted("r1", 2)
	readOnly2 := func(m os.FileMode) { _ = os.Chmod(w.dir, m) }
	defer readOnly2(0o750)
	readOnly2(0o500)
	w.say("r1", true)
	time.Sleep(500 * time.Millisecond)
	readOnly2(0o750)
	w.until(warden.Frozen, "could not be written down")
	w.did(nothing)
}

func TestReservedBeforeSnapshot(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	seen := make(chan string, 4)
	w.fake.onCreate = func() {
		st, _ := state(w.dir, "node1")
		seen <- st
		time.Sleep(500 * time.Millisecond) // time for the second request
	}
	w.start()
	for _, id := range []string{"r1", "r2"} {
		req := leaseReq(id, 30)
		publish(t, w.dnc, w.env.seal(t, "node1", envelope.SnapshotRequest, warden.SnapshotRequestSubject("node1"), req))
	}
	w.until(warden.Armed, "")
	time.Sleep(700 * time.Millisecond)
	if st := <-seen; st != warden.Reserved || len(seen) != 0 {
		t.Fatalf("snapshot while %s, %d more", st, len(seen))
	}
}

func TestBrokersAreNotRolledBack(t *testing.T) {
	w := newWorld(t)
	w.cfg.NATS.URL = "tls://node3.mesh.example:4222, tls://node1.mesh.example:4222"
	if g := w.start().ask("r1", 1); g.Approved || !strings.Contains(g.Reason, "broker") {
		t.Fatalf("%+v", g)
	}
}

// The connection was lost for a moment before the deadline. A report can have been lost with it.
func TestReconnectIsNotListening(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.start().granted("r1", 4)
	time.Sleep(3200 * time.Millisecond) // inside the window before the deadline
	if err := w.wnc.Conn().ForceReconnect(); err != nil {
		t.Fatal(err)
	}
	w.until(warden.Frozen, "did not listen")
	w.did(nothing)
}

// The heartbeat from before the report proves nothing.
func TestOldHeartbeatDoesNotConfirm(t *testing.T) {
	t.Parallel()
	w := newWorld(t).start()
	if err := w.dnc.PublishHeartbeat(protocol.Heartbeat{Host: "node1", Healthy: true}); err != nil {
		t.Fatal(err)
	}
	w.granted("r1", 30)
	w.say("r1", true)
	w.until(warden.Frozen, "no healthy heartbeat")
}

// The guest is healthy and says so. That another host has a heartbeat which nobody can read must not cost it its data.
func TestUnreadableHeartbeatOfAnotherHost(t *testing.T) {
	t.Parallel()
	w := newWorld(t).start()
	js, err := w.dnc.Conn().JetStream()
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(protocol.BucketState)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Put(protocol.KeyHeartbeat("other"), []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.dnc.ListHeartbeats(); err == nil {
		t.Fatal("the list has no error")
	}
	w.beats("node1", true)
	w.granted("r1", 30)
	w.say("r1", true)
	w.until("closed", "no rollback")
	w.did(nothing)
}

// A guest that waits for a person is not restarted, and its hypervisor does not count as healthy.
func TestFrozenAppIsLeftAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	no := false
	w.cfg.OCIApps = []warden.OCIAppConfig{{Name: "node1", ObserveOnly: &no}}
	w.start().granted("r1", 30)
	w.say("r1", true)
	w.until(warden.Frozen, "no healthy heartbeat")
	time.Sleep(1200 * time.Millisecond)
	list, err := w.dnc.ListHeartbeats()
	if err != nil || len(list) != 1 || list[0].Host != "hv2" || list[0].Healthy || list[0].Units["recovery:node1"] != warden.Frozen {
		t.Fatal(list, err)
	}
	w.fake.mu.Lock()
	w.fake.set("node1", "Stopped")
	w.fake.mu.Unlock()
	time.Sleep(2200 * time.Millisecond)
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	if len(w.fake.restarted) != 0 {
		t.Fatal("restarted")
	}
}

func TestDamagedRecoveryBlocks(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(w.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, "recovery.node1.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := w.start().ask("r1", 1); g.Approved {
		t.Fatal("approved")
	}
	waitMetric(t, w.env, `rhizod_warden_recoveries{state="frozen"} 1`)
	if _, err := warden.Resolve(w.dir, "node1", "x"); err == nil {
		t.Fatal("resolved a file that nobody can read")
	}
}

// ---------------------------------------------------------------------------------------------------------------------

// child is all that a Warden in a process of its own needs.
type child struct {
	Host, Guest, Dir, URL, Cert, Key, CA, Sign, Trust, CrashAt string
	Real                                                       bool
	Control                                                    control.Config
}

// diskIncus keeps its guest in a file, and ends the process at one point.
type diskIncus struct {
	*fakeIncus
	file, crashAt string
}

func (d diskIncus) point(op string) {
	if op == d.crashAt {
		os.Exit(9)
	}
}

func (d diskIncus) do(op, instance, status string, fn func(i *warden.InstanceInfo)) error {
	d.point(op + " before")
	i := d.load()
	if status != "" {
		i.Status = status
	}
	if fn != nil {
		fn(&i)
	}
	data, _ := json.Marshal(i)
	if err := os.WriteFile(d.file, data, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(d.file+".log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprint(f, op, " ")
	f.Close()
	d.point(op + " after")
	return nil
}

func (d diskIncus) load() (i warden.InstanceInfo) {
	data, _ := os.ReadFile(d.file)
	_ = json.Unmarshal(data, &i)
	return i
}
func (d diskIncus) ListInstances(context.Context) ([]warden.InstanceInfo, error) {
	return []warden.InstanceInfo{d.load()}, nil
}
func (d diskIncus) CreateSnapshot(_ context.Context, instance, name string) error {
	return d.do("snapshot", instance, "", func(i *warden.InstanceInfo) {
		i.Snapshots = append(i.Snapshots, warden.SnapshotInfo{Name: name, CreatedAt: time.Now().UTC()})
	})
}
func (d diskIncus) StopInstance(_ context.Context, i string) error {
	return d.do("stop", i, "Stopped", nil)
}
func (d diskIncus) RestoreSnapshot(_ context.Context, i, _ string) error {
	return d.do("restore", i, "", nil)
}
func (d diskIncus) StartInstance(_ context.Context, i string) error {
	return d.do("start", i, "Running", nil)
}

func TestWardenProcess(t *testing.T) {
	arg := os.Getenv("RHIZOD_TEST_WARDEN")
	if arg == "" {
		t.Skip("runs as a child of TestCrashAnywhere")
	}
	var c child
	if err := json.Unmarshal([]byte(arg), &c); err != nil {
		t.Fatal(err)
	}
	nc, err := nervous.Connect(nervous.Config{Gate: authority.New("warden", authority.Enforce), URL: c.URL, CertFile: c.Cert, KeyFile: c.Key, CAFile: c.CA, Name: c.Host, Control: c.Control})
	if err != nil {
		t.Fatal(err)
	}
	var runner warden.IncusRunner = diskIncus{newFakeIncus(), c.Dir + "/guest.json", c.CrashAt}
	if c.Real {
		runner = realIncus{warden.RealIncus(nc.Gate()), c.Guest, c.Dir + "/calls", c.CrashAt}
	}
	w, err := warden.New(warden.Config{Host: c.Host, KeyFile: c.Sign, TrustedKeysFile: c.Trust, SeenFile: c.Dir + "/seen", BudgetFile: c.Dir + "/budgets.json",
		MetricsFile: c.Dir + "/warden.prom", RollbackAllowlist: []string{c.Guest}, MinRollbackSec: 1, PollIntervalSec: 1, ConfirmSec: 20, RestoreGraceSec: 120},
		nc, nil, runner)
	if err != nil {
		t.Fatal(err)
	}
	w.SetRollbackWait(20 * time.Second)
	_ = w.Run(context.Background())
}

// A Warden process ends at every point of a recovery, without any chance to clean up. The next one completes what is
// certain, repeats no restore, and freezes the rest.
func TestCrashAnywhere(t *testing.T) {
	cases := []struct{ at, state, why, log string }{
		{"snapshot before", "closed", "changed nothing", ""},
		{"snapshot after", "closed", "changed nothing", "snapshot "},
		{"stop before", "closed", "after the rollback", "snapshot stop restore start "},
		{"stop after", "closed", "after the rollback", "snapshot stop stop restore start "},
		{"restore before", warden.Frozen, "during the restore", "snapshot stop "},
		{"restore after", warden.Frozen, "during the restore", "snapshot stop restore "},
		{"start before", "closed", "after the rollback", "snapshot stop restore start "},
		{"start after", "closed", "after the rollback", "snapshot stop restore start "},
	}
	hosts := []string{"broker", "node1"}
	for i := range cases {
		hosts = append(hosts, fmt.Sprintf("hv%d", i), fmt.Sprintf("g%d", i))
	}
	env := setupTestEnv(t, hosts)
	dnc := env.connect(t, "node1")
	run := func(c child) *exec.Cmd {
		arg, _ := json.Marshal(c)
		cmd := exec.Command(os.Args[0], "-test.run=^TestWardenProcess$")
		cmd.Env = append(os.Environ(), "RHIZOD_TEST_WARDEN="+string(arg))
		log, err := os.Create(c.Dir + "/log" + strings.ReplaceAll(c.CrashAt, " ", "-"))
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); log.Close() })
		return cmd
	}
	var children []child
	var procs []*exec.Cmd
	for i, c := range cases {
		hv, g := fmt.Sprintf("hv%d", i), fmt.Sprintf("g%d", i)
		ch := child{Host: hv, Guest: g, Dir: t.TempDir(), URL: env.natsURL, Cert: env.certs[hv][0], Key: env.certs[hv][1], CA: env.caFile,
			Sign: env.privKeys[hv], Trust: env.trustFile, CrashAt: c.at, Control: env.sw.Host()}
		data, _ := json.Marshal(warden.InstanceInfo{Name: g, Status: "Running", Config: map[string]string{"volatile.uuid": g}})
		if err := os.WriteFile(ch.Dir+"/guest.json", data, 0o600); err != nil {
			t.Fatal(err)
		}
		children = append(children, ch)
		procs = append(procs, run(ch))
	}
	for i, ch := range children {
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if data, _ := os.ReadFile(ch.Dir + "/warden.prom"); len(data) > 0 {
				break
			}
			if time.Now().After(end) {
				t.Fatal("child does not start")
			}
		}
		req := warden.SnapshotRequest{RequestID: "r" + ch.Guest, IncidentID: protocol.NewIncidentID(), Host: ch.Guest, Hypervisor: ch.Host, Instance: ch.Guest,
			RollbackAfterSec: 2, Timestamp: time.Now().UTC()}
		publish(t, dnc, env.seal(t, ch.Guest, envelope.SnapshotRequest, warden.SnapshotRequestSubject(ch.Guest), req))
		_ = i
	}
	for i, p := range procs {
		if _ = p.Wait(); p.ProcessState.ExitCode() != 9 {
			t.Fatalf("%s: child ended with %v", cases[i].at, p.ProcessState)
		}
		children[i].CrashAt = ""
		run(children[i])
	}
	// The guests are up as soon as they run. The heartbeat says so.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			for _, ch := range children {
				if (diskIncus{file: ch.Dir + "/guest.json"}).load().Status == "Running" {
					_ = dnc.PublishHeartbeat(protocol.Heartbeat{Host: ch.Guest, Healthy: true})
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	for i, c := range cases {
		dir := lease.DirFor(children[i].Dir + "/budgets.json")
		t.Run(c.at, func(t *testing.T) {
			until(t, dir, children[i].Guest, c.state, c.why)
		})
	}
	time.Sleep(2 * time.Second) // nothing more may happen
	for i, c := range cases {
		log, _ := os.ReadFile(children[i].Dir + "/guest.json.log")
		if string(log) != c.log {
			t.Errorf("%s: did %q, want %q", c.at, log, c.log)
		}
	}
}

func TestCrossHostRecoveryProbeWaitsAndPasses(t *testing.T) {
	t.Parallel()
	var probeOK atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !probeOK.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	w := newWorld(t)
	w.cfg.ConfirmSec = 6
	w.cfg.RecoveryProbes = map[string]string{"node1": srv.URL}
	w.start()
	w.beats("node1", true)
	w.granted("rp1", 10)
	w.say("rp1", true)

	// Guest reports healthy, but external probe is failing: recovery must stay in Confirming.
	w.until(warden.Confirming, "")
	deadline := time.Now().Add(4 * time.Second)
	for hits.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if hits.Load() < 1 {
		t.Fatal("expected external probe to be called")
	}
	if st, why := state(w.dir, "node1"); st != warden.Confirming {
		t.Fatalf("closed early while probe failed: %s (%s)", st, why)
	}

	// Once the external probe passes, the recovery closes cleanly.
	probeOK.Store(true)
	w.until("closed", "external probe ok")
	waitMetric(t, w.env, `rhizod_warden_recovery_probe_result{instance="node1"} 1`)
	w.did(nothing)
}

func TestCrossHostRecoveryProbeFreezesOnTimeout(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)

	w := newWorld(t)
	w.cfg.ConfirmSec = 2
	w.cfg.RecoveryProbes = map[string]string{"node1": srv.URL}
	w.start()
	w.beats("node1", true)
	w.granted("rp2", 10)
	w.say("rp2", true)

	w.until(warden.Frozen, "external recovery probe did not pass in time")
	waitMetric(t, w.env, `rhizod_warden_recovery_probe_result{instance="node1"} 0`)
	w.did(nothing)
}

func TestInvalidRecoveryProbeURL(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	_, err := warden.New(warden.Config{
		Host:           "hv2",
		RecoveryProbes: map[string]string{"proxy": "ftp://proxy.example.internal/"},
	}, w.wnc, nil, nil)
	if err == nil {
		t.Fatal("expected error for non-http(s) recovery_probes URL")
	}
}
