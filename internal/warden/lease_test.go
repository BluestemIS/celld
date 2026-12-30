package warden_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
)

func leaseReq(id string, after int) warden.SnapshotRequest {
	return warden.SnapshotRequest{RequestID: id, IncidentID: protocol.NewIncidentID(), Host: "node1", Hypervisor: "hv2",
		Instance: "node1", RollbackAfterSec: after, Timestamp: time.Now().UTC()}
}

// No snapshot is taken during a repair in the guest. A rollback waits for the guest, but not for ever.
func TestWardenAndGuestExcludeEachOther(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	dnc := env.connect(t, "node1")
	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}
	startWarden(t, env, env.connect(t, "hv2"), warden.Config{RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1,
		MaxRollbackSec: 60, PollIntervalSec: 60}, fake)
	guest := lease.NewManager(dnc, lease.Config{Owner: "node1", Dir: t.TempDir()}).Host("node1", "hv2")
	take := func() *lease.Lease {
		t.Helper()
		l, err := guest.Acquire(context.Background(), "repair")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	l := take()
	if g := sendSnapshotReq(t, dnc, env, leaseReq("req-1", 1)); g.Approved {
		t.Fatal("snapshot during a repair")
	}
	l.Release()
	time.Sleep(200 * time.Millisecond) // the refusal goes out just before the Warden lets go of the guest
	if g := sendSnapshotReq(t, dnc, env, leaseReq("req-2", 1)); !g.Approved {
		t.Fatal(g.Reason)
	}
	restores := func() int { fake.mu.Lock(); defer fake.mu.Unlock(); return len(fake.restored) }
	var err error
	for end := time.Now().Add(900 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if l, err = guest.Acquire(context.Background(), "repair"); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1700 * time.Millisecond)
	if restores() != 0 {
		t.Fatal("rolled back in the middle of a repair, without waiting")
	}
	for end := time.Now().Add(6 * time.Second); restores() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the repair in the guest blocks the rollback for ever")
		}
	}
	l.Release()
}

// A Warden that finds work of an earlier one records its end, and does not repeat it.
func TestWardenStart(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	wnc := env.connect(t, "hv2")
	fake := newFakeIncus()
	fake.instances["app"] = warden.InstanceInfo{Name: "app", Status: "Running", Type: "container"}
	l, err := lease.NewManager(wnc, lease.Config{Owner: "hv2", Dir: lease.DirFor(env.baseDir() + "/budgets.json")}).
		Instance("hv2", "app").Acquire(context.Background(), "restart")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	_ = l.Act(ctx, "restart", "app", nil, func(context.Context) error { cancel(); return nil })
	l.Release()
	startWarden(t, env, wnc, warden.Config{PollIntervalSec: 60}, fake)
	waitMetric(t, env, `rhizod_actions_open{role="warden"} 0`)
	waitMetric(t, env, `rhizod_actions_broken_off{role="warden"} 1`)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.restarted) != 0 {
		t.Fatal("restarted again")
	}
}

func TestUnsettledIncusBlocks(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	dnc, wnc := env.connect(t, "node1"), env.connect(t, "hv2")
	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Stopped", Type: "container"}
	// An earlier Warden was stopped during a rollback.
	l, err := lease.NewManager(wnc, lease.Config{Owner: "hv2", Dir: lease.DirFor(env.baseDir() + "/budgets.json")}).
		Instance("hv2", "node1").Acquire(context.Background(), "roll back")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	_ = l.Act(ctx, "rollback", "node1", nil, func(context.Context) error { cancel(); return nil })
	l.Release()

	startWarden(t, env, wnc, warden.Config{RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1, MaxRollbackSec: 60, PollIntervalSec: 60}, fake)
	ask := func(id string, want bool) {
		t.Helper()
		if g := sendSnapshotReq(t, dnc, env, leaseReq(id, 60)); g.Approved != want {
			t.Fatalf("%s: approved=%v %s", id, g.Approved, g.Reason)
		}
	}
	ask("req-1", false) // stopped
	fake.mu.Lock()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}
	fake.unsettled = errors.New("incus is at work")
	fake.mu.Unlock()
	ask("req-2", false)
	fake.mu.Lock()
	fake.unsettled = nil
	fake.mu.Unlock()
	// The refusal goes out just before the Warden lets go of the guest.
	time.Sleep(200 * time.Millisecond)
	ask("req-3", true)
}

// Whoever gets a grant starts at once, and needs the lease of the guest for that. So the Warden has let go of it before,
// and nothing that it does after the grant matters, such as a trace that takes long.
func TestLeaseIsFreeAtTheGrant(t *testing.T) {
	t.Parallel()
	w := newWorld(t).start()
	guest := lease.NewManager(w.dnc, lease.Config{Owner: "node1", Dir: t.TempDir()}).Host("node1", "hv2")
	w.env.opikMu.Lock() // the server of the traces hangs
	defer w.env.opikMu.Unlock()
	w.granted("r1", 30)
	l, err := guest.Acquire(context.Background(), "update")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	// The guest is at work, and the recovery is still the first one.
	if g := w.ask("r2", 30); g.Approved {
		t.Error("a second snapshot")
	}
	if st, why := state(w.dir, "node1"); st != warden.Armed || last(w.dir, "node1").ID != "" {
		t.Errorf("%s (%s)", st, why)
	}
	w.did(nothing)
}

// The Warden is replaced while a recovery is armed. For the disk and the mesh that is the same as an end between the
// release of the lease and the grant. The next Warden goes on with the recovery, and the lease is in nobody's way.
func TestNextWardenAfterTheRelease(t *testing.T) {
	t.Parallel()
	w := newWorld(t).start()
	w.granted("r1", 30)
	w.stop()
	w.wnc.Close()
	w.wnc = w.env.connect(t, "hv2")
	w.beats("node1", true)
	w.start()
	w.say("r1", true) // nothing was installed
	w.until("closed", "no rollback")
	w.granted("r2", 30) // at once: the first refusal would mean a lease left behind
	w.did(nothing)
}
