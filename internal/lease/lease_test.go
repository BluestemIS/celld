package lease

import (
	"context"
	"encoding/json"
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

	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// memStore behaves like the brokers: one revision counter, conditional writes.
type memStore struct {
	mu   sync.Mutex
	rev  uint64
	recs map[string]memRec
	// fault runs before a write. "lost" stores the record but reports an error, "down" does neither.
	fault func(rec protocol.LeaseRecord) string
}
type memRec struct {
	data []byte
	rev  uint64
}

var errDown = errors.New("no answer")

func newStore() *memStore { return &memStore{recs: map[string]memRec{}} }

func (s *memStore) ReadLease(name string) ([]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[name]
	return r.data, r.rev, nil
}

func (s *memStore) WriteLease(name string, data []byte, rev uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kind := ""
	if s.fault != nil {
		var rec protocol.LeaseRecord
		_ = json.Unmarshal(data, &rec)
		kind = s.fault(rec)
	}
	if kind == "down" {
		return 0, errDown
	}
	if s.recs[name].rev != rev {
		return 0, ErrConflict
	}
	s.rev++
	s.recs[name] = memRec{data, s.rev}
	if kind == "lost" {
		return 0, errDown
	}
	return s.rev, nil
}

func (s *memStore) setFault(f func(protocol.LeaseRecord) string) {
	s.mu.Lock()
	s.fault = f
	s.mu.Unlock()
}

func (s *memStore) record(name string) (rec protocol.LeaseRecord) {
	data, _, _ := s.ReadLease(name)
	_ = json.Unmarshal(data, &rec)
	return rec
}

const ttl = 300 * time.Millisecond

var bg = context.Background()

// program is one rhizod process. Processes of the same host share dir.
func program(st Store, dir, owner string, settled func(context.Context, Work) (string, error)) *Manager {
	return NewManager(st, Config{Owner: owner, Dir: dir, TTL: ttl, Settled: settled})
}

func must(t *testing.T, r *Resource) *Lease {
	t.Helper()
	l, err := r.Acquire(bg, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Release)
	return l
}

// eventually gives the lease that the resource grants after a while.
func eventually(t *testing.T, r *Resource) *Lease {
	t.Helper()
	for end := time.Now().Add(20 * ttl); time.Now().Before(end); time.Sleep(ttl / 20) {
		if l, err := r.Acquire(bg, "test"); err == nil {
			t.Cleanup(l.Release)
			return l
		}
	}
	t.Fatal("never granted")
	return nil
}

func nothing(context.Context) error { return nil }

// hang simulates a process that stops running: no renewal, no reaction.
func hang(l *Lease) {
	l.mu.Lock()
	l.expire.Stop()
	close(l.stop)
	l.stop = make(chan struct{})
	l.mu.Unlock()
	<-l.done
}

func TestOneOwner(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	a, b := program(st, dir, "node1", nil).Resource("host.node1"), program(st, dir, "node1", nil).Resource("host.node1")
	l := must(t, a)
	// The same host name is no reason to share: another program, or another part of this one.
	for _, r := range []*Resource{a, b} {
		if _, err := r.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
			t.Fatalf("got %v", err)
		}
	}
	time.Sleep(3 * ttl) // renewal keeps it
	if _, err := b.Acquire(bg, "x"); !errors.Is(err, ErrBusy) || l.Context().Err() != nil {
		t.Fatalf("got %v, %v", err, l.Context().Err())
	}
	l.Release()
	n := must(t, b)
	if n.Epoch() <= l.Epoch() {
		t.Fatalf("epoch %d after %d", n.Epoch(), l.Epoch())
	}
}

func TestManyAtOnce(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	var inside, worked atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go (func() {
			defer wg.Done()
			r := program(st, dir, "node1", nil).Resource("host.node1")
			for end := time.Now().Add(5 * ttl); time.Now().Before(end); {
				l, err := r.Acquire(bg, "race")
				if err != nil {
					time.Sleep(time.Millisecond)
					continue
				}
				_ = l.Act(l.Context(), "x", "y", nil, func(context.Context) error {
					if inside.Add(1) != 1 {
						t.Error("two at once")
					}
					time.Sleep(2 * time.Millisecond)
					inside.Add(-1)
					worked.Add(1)
					return nil
				})
				l.Release()
			}
		})()
	}
	wg.Wait()
	if worked.Load() < 10 {
		t.Fatalf("only %d", worked.Load())
	}
}

// The old owner hangs past its term, somebody else takes over, then the old one wakes up.
func TestWokenOwnerCannotAct(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	old := must(t, program(st, dir, "node1", nil).Resource("host.node1"))
	hang(old)
	b := program(st, dir, "node1", nil).Resource("host.node1")
	if _, err := b.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("the term had not passed: %v", err)
	}
	next := eventually(t, b)
	ran := false
	err := old.Act(bg, "restart", "db", nil, func(context.Context) error { ran = true; return nil })
	if ran || !errors.Is(err, ErrLost) || old.Context().Err() == nil {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	if err := next.Act(bg, "restart", "db", nil, nothing); err != nil {
		t.Fatal(err)
	}
}

// The same on another host: there is no common directory, so the brokers have to refuse.
func TestWokenOwnerElsewhereCannotAct(t *testing.T) {
	st := newStore()
	old := must(t, program(st, t.TempDir(), "a", nil).Resource("shared"))
	hang(old)
	eventually(t, program(st, t.TempDir(), "b", nil).Resource("shared"))
	// Even if the old owner believes that no time has passed.
	old.from = time.Now()
	ran := false
	if err := old.Act(bg, "x", "y", nil, func(context.Context) error { ran = true; return nil }); ran || !errors.Is(err, ErrLost) {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
}

// The work itself hangs. The lease lapses, but the next owner waits for the work.
func TestHandoverWaitsForWork(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	settled := atomic.Bool{}
	check := func(_ context.Context, w Work) (string, error) {
		if w.Op != "restart" || w.Target != "db" {
			t.Errorf("asked about %+v", w)
		}
		if settled.Load() {
			return "active", nil
		}
		return "", errors.New("job is queued")
	}
	old := must(t, program(st, dir, "node1", check).Resource("host.node1"))
	started, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- old.Act(old.Context(), "restart", "db", nil, func(ctx context.Context) error {
			close(started)
			<-finish
			return ctx.Err()
		})
	}()
	<-started
	st.setFault(func(protocol.LeaseRecord) string { return "down" })
	<-old.Context().Done() // the brokers do not answer any more
	st.setFault(nil)
	r := program(st, dir, "node1", check).Resource("host.node1")
	for end := time.Now().Add(3 * ttl); time.Now().Before(end); time.Sleep(ttl / 10) {
		if _, err := r.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
			t.Fatalf("granted during the work: %v", err)
		}
	}
	close(finish)
	if err := <-result; !errors.Is(err, ErrLost) {
		t.Fatalf("got %v", err)
	}
	var err error
	for end := time.Now().Add(5 * ttl); time.Now().Before(end) && !errors.Is(err, ErrUnsettled); time.Sleep(ttl / 10) {
		if _, err = r.Acquire(bg, "x"); err == nil {
			t.Fatal("granted although the work had not settled")
		}
	}
	if !errors.Is(err, ErrUnsettled) {
		t.Fatalf("got %v", err)
	}
	settled.Store(true)
	if err := eventually(t, r).Act(bg, "restart", "db", nil, nothing); err != nil {
		t.Fatal(err)
	}
}

func TestOpenWorkWithoutJudgeBlocks(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	r := program(st, dir, "node1", nil).Resource("host.node1")
	l := must(t, r)
	ctx, cancel := context.WithCancel(bg)
	if err := l.Act(ctx, "restart", "db", nil, func(context.Context) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if err := l.Act(bg, "restart", "db", nil, nothing); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("got %v", err)
	}
	l.Release()
	if _, err := r.Acquire(bg, "x"); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("got %v", err)
	}
}

// A renewal and a release that arrive after somebody else has taken over change nothing.
func TestLateWritesKeepTheNewOwner(t *testing.T) {
	for _, owner := range []string{"node1", "other"} {
		t.Run(owner, func(t *testing.T) {
			st := newStore()
			old := must(t, program(st, t.TempDir(), "node1", nil).Resource("host.node1"))
			hang(old)
			next := eventually(t, program(st, t.TempDir(), owner, nil).Resource("host.node1"))
			old.from = time.Now()
			if err := old.Confirm(); !errors.Is(err, ErrLost) {
				t.Fatalf("renewed: %v", err)
			}
			old.Release()
			if rec := st.record("host.node1"); rec.ID != next.rec.ID || rec.Released {
				t.Fatalf("changed: %+v", rec)
			}
			if err := next.Act(bg, "x", "y", nil, nothing); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A write whose answer is lost is still the write of this owner.
func TestLostAnswer(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	r := program(st, dir, "node1", nil).Resource("host.node1")
	l := must(t, r)
	st.setFault(func(protocol.LeaseRecord) string { return "lost" })
	if err := l.Confirm(); !errors.Is(err, errDown) {
		t.Fatalf("got %v", err)
	}
	st.setFault(nil)
	if err := l.Act(bg, "x", "y", nil, nothing); err != nil {
		t.Fatal(err)
	}
	st.setFault(func(protocol.LeaseRecord) string { return "lost" })
	_ = l.Confirm()
	st.setFault(nil)
	l.Release()
	must(t, r) // released at once, not after the term
}

func TestNoAnswerEndsTheWork(t *testing.T) {
	st := newStore()
	l := must(t, program(st, t.TempDir(), "node1", nil).Resource("host.node1"))
	st.setFault(func(protocol.LeaseRecord) string { return "down" })
	start := time.Now()
	ran := false
	if err := l.Act(bg, "x", "y", nil, func(context.Context) error { ran = true; return nil }); ran || err == nil {
		t.Fatalf("acted without an answer: %v", err)
	}
	<-l.Context().Done()
	if d := time.Since(start); d >= ttl*95/100 || !errors.Is(context.Cause(l.Context()), ErrLost) {
		t.Fatalf("ended after %s: %v", d, context.Cause(l.Context()))
	}
	// The refused work never began, so it does not block the next owner.
	st.setFault(nil)
	if f, err := l.m.readFence("host.node1"); err != nil || f.Open != nil {
		t.Fatalf("%+v %v", f, err)
	}
}

// A machine that was suspended finds its monotonic clock unchanged.
func TestSuspendedMachine(t *testing.T) {
	l := must(t, program(newStore(), t.TempDir(), "node1", nil).Resource("host.node1"))
	hang(l)
	at := time.Now()
	l.m.now = func() time.Time { return at.Add(time.Hour).Round(0) }
	if err := l.Confirm(); !errors.Is(err, ErrLost) {
		t.Fatalf("got %v", err)
	}
}

// The wall clocks of two hosts can differ. Neither an old nor a future time in the record may count.
func TestClocksAreNotCompared(t *testing.T) {
	for _, off := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
		st := newStore()
		data, _ := json.Marshal(protocol.LeaseRecord{Owner: "x", ID: "1", Epoch: 4, TTL: ttl, ExpiresAt: time.Now().Add(off)})
		_, _ = st.WriteLease("host.node1", data, 0)
		r := program(st, t.TempDir(), "node1", nil).Resource("host.node1")
		if _, err := r.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
			t.Fatalf("%s: %v", off, err)
		}
		time.Sleep(ttl + ttl/10)
		if l := must(t, r); l.Epoch() != 5 {
			t.Fatalf("epoch %d", l.Epoch())
		}
	}
}

func TestPeersExcludeEachOther(t *testing.T) {
	st := newStore()
	guest := program(st, t.TempDir(), "node1", nil).Resource("host.node1", "warden.hv1.node1")
	hyper := program(st, t.TempDir(), "hv1", nil).Resource("warden.hv1.node1", "host.node1")
	l := must(t, guest)
	if _, err := hyper.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	if !st.record("warden.hv1.node1").Released {
		t.Fatal("the refused side kept its record")
	}
	over, err := hyper.AcquireOver(bg, "roll back")
	if err != nil {
		t.Fatal(err)
	}
	over.Release()
	l.Release()
	h := must(t, hyper)
	if _, err := guest.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	h.Release()

	var inside atomic.Int32
	var wg sync.WaitGroup
	for _, r := range []*Resource{guest, hyper} {
		wg.Add(1)
		go (func() {
			defer wg.Done()
			for end := time.Now().Add(3 * ttl); time.Now().Before(end); {
				if l, err := r.Acquire(bg, "race"); err == nil {
					if inside.Add(1) != 1 {
						t.Error("both at once")
					}
					time.Sleep(time.Millisecond)
					inside.Add(-1)
					l.Release()
				}
			}
		})()
	}
	wg.Wait()
}

func TestBrokersLostTheirData(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	r := program(st, dir, "node1", nil).Resource("host.node1")
	for range 3 {
		must(t, r).Release()
	}
	old := must(t, r)
	st.mu.Lock()
	st.recs = map[string]memRec{}
	st.mu.Unlock()
	next := must(t, program(st, dir, "node1", nil).Resource("host.node1"))
	if next.Epoch() <= old.Epoch() {
		t.Fatalf("epoch %d after %d", next.Epoch(), old.Epoch())
	}
	if err := old.Act(bg, "x", "y", nil, nothing); !errors.Is(err, ErrLost) {
		t.Fatalf("got %v", err)
	}
}

// The brokers got an old copy of their data back, in which the old owner still has the lease. This host knows better.
func TestBrokersRestored(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	old := must(t, program(st, dir, "node1", nil).Resource("host.node1"))
	hang(old)
	st.mu.Lock()
	backup := st.recs["host.node1"]
	st.mu.Unlock()
	eventually(t, program(st, dir, "node1", nil).Resource("host.node1"))
	st.mu.Lock()
	st.recs["host.node1"] = backup
	st.mu.Unlock()
	old.from = time.Now()
	ran := false
	if err := old.Act(bg, "x", "y", nil, func(context.Context) error { ran = true; return nil }); ran || !errors.Is(err, ErrLost) {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
}

// Jumping the clock forward and backward across expiry and restart never revives an expired lease.
func TestLeaseClockJumpsAndRestart(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	at := time.Now()
	clock := at
	m1 := program(st, dir, "node1", nil)
	m1.now = func() time.Time { return clock }
	old := must(t, m1.Resource("host.node1"))
	hang(old)

	// Jump forward past the term (including wall-only jump as after suspend/NTP step): old lease expires.
	clock = at.Add(time.Hour).Round(0)
	if err := old.Confirm(); !errors.Is(err, ErrLost) {
		t.Fatalf("expected ErrLost after forward jump, got %v", err)
	}

	// Jump wall clock backward by 2 hours: the expired lease must never become valid again.
	clock = at.Add(-time.Hour).Round(0)
	ran := false
	if err := old.Confirm(); err == nil {
		t.Fatal("backward clock jump revived Confirm on expired lease")
	}
	if err := old.Act(bg, "restart", "db", nil, func(context.Context) error { ran = true; return nil }); ran || err == nil {
		t.Fatalf("backward clock jump allowed expired lease to Act: ran=%v err=%v", ran, err)
	}

	// Simulated restart with wall clock still 1h behind the recorded ExpiresAt: new manager ignores wall ExpiresAt,
	// measures one full monotonic TTL on its own clock, and then takes over with a strictly higher epoch.
	m2 := program(st, dir, "node1", nil)
	restartBase := time.Now()
	m2Clock := restartBase
	m2.now = func() time.Time { return m2Clock }
	r2 := m2.Resource("host.node1")
	if _, err := r2.Acquire(bg, "after-restart"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected first sight after restart to wait one TTL, got %v", err)
	}
	m2Clock = restartBase.Add(ttl / 2)
	if _, err := r2.Acquire(bg, "after-restart"); !errors.Is(err, ErrBusy) {
		t.Fatalf("granted before monotonic TTL elapsed: %v", err)
	}
	m2Clock = restartBase.Add(ttl + time.Millisecond)
	next := must(t, r2)
	if next.Epoch() <= old.Epoch() {
		t.Fatalf("epoch did not advance across restart: got %d after %d", next.Epoch(), old.Epoch())
	}
	if err := old.Act(bg, "restart", "db", nil, func(context.Context) error { ran = true; return nil }); ran || err == nil {
		t.Fatalf("old lease acted after replacement: ran=%v err=%v", ran, err)
	}
}

func TestOldRecord(t *testing.T) {
	st := newStore()
	data, _ := json.Marshal(map[string]any{"owner": "node1", "expires_at": time.Now().Add(time.Minute)})
	_, _ = st.WriteLease("host.node1", data, 0)
	m := program(st, t.TempDir(), "node1", nil)
	at := time.Now()
	m.now = func() time.Time { return at }
	r := m.Resource("host.node1")
	for _, d := range []time.Duration{0, oldTTL - time.Second} {
		m.now = func() time.Time { return at.Add(d) }
		if _, err := r.Acquire(bg, "x"); !errors.Is(err, ErrBusy) {
			t.Fatalf("after %s: %v", d, err)
		}
	}
	m.now = func() time.Time { return at.Add(oldTTL) }
	must(t, r)
}

func TestRefusals(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	r := program(st, dir, "node1", nil).Resource("host.node1")
	l := must(t, r)
	no := errors.New("paused")
	ran := false
	do := func(context.Context) error { ran = true; return nil }
	if err := l.Act(bg, "x", "y", func(context.Context) error { return no }, do); !errors.Is(err, no) || ran {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	if err := l.Act(bg, "x", "y", nil, func(context.Context) error { return no }); !errors.Is(err, no) {
		t.Fatal(err)
	}
	if err := l.Act(bg, "x", "y", nil, nothing); err != nil {
		t.Fatalf("a failed change with a known end blocks: %v", err)
	}
	if err := (*Lease)(nil).Act(bg, "x", "y", nil, do); err == nil || ran {
		t.Fatal("acted without a lease")
	}
	if (*Lease)(nil).Context().Err() == nil {
		t.Fatal("no lease, but a live context")
	}
	if _, err := (*Resource)(nil).Acquire(bg, "x"); err == nil {
		t.Fatal("no manager")
	}
	l.Release()
	if err := l.Act(bg, "x", "y", nil, do); err == nil || ran {
		t.Fatal("acted after the release")
	}
	if err := os.WriteFile(filepath.Join(dir, "lease.host.node1.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Acquire(bg, "x"); err == nil {
		t.Fatal("ignored a damaged file")
	}
}

// results gives the results of all actions in the journal, by action.
func results(t *testing.T, m *Manager) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	if err := journal.Open(journal.File(m.cfg.Dir)).Send(func(r journal.Record) error {
		out[r.ID] = append(out[r.ID], r.Result)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func one(t *testing.T, m *Manager, want ...string) {
	t.Helper()
	got := results(t, m)
	if len(got) != 1 {
		t.Fatalf("%d actions: %v", len(got), got)
	}
	for _, r := range got {
		if !slices.Equal(r, want) {
			t.Fatalf("recorded %v, want %v", r, want)
		}
	}
}

func TestResultsAreRecorded(t *testing.T) {
	bad := errors.New("bad")
	for _, c := range []struct {
		name string
		want []string
		do   func(cancel func()) error
	}{
		{"ok", []string{"started", "ok"}, func(func()) error { return nil }},
		{"failed", []string{"started", "failed"}, func(func()) error { return bad }},
		{"broken off", []string{"started", "unknown"}, func(cancel func()) error { cancel(); return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := program(newStore(), t.TempDir(), "node1", nil)
			l := must(t, m.Resource("host.node1"))
			ctx, cancel := context.WithCancel(bg)
			_ = l.Act(ctx, "restart", "db", nil, func(context.Context) error { return c.do(cancel) })
			one(t, m, c.want...)
		})
	}
	st := newStore()
	m := program(st, t.TempDir(), "node1", nil)
	l := must(t, m.Resource("host.node1"))
	st.setFault(func(protocol.LeaseRecord) string { return "down" })
	_ = l.Act(bg, "restart", "db", nil, nothing)
	one(t, m, "started", "not_started")
}

// What cannot be recorded is not done, and does not count against the limits.
func TestNoRecordNoChange(t *testing.T) {
	m := program(newStore(), t.TempDir(), "node1", nil)
	l := must(t, m.Resource("host.node1"))
	if err := os.WriteFile(journal.File(m.cfg.Dir), []byte("nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ran, asked := false, false
	err := l.Act(bg, "x", "y", func(context.Context) error { asked = true; return nil }, func(context.Context) error { ran = true; return nil })
	if err == nil || ran || asked {
		t.Fatalf("err=%v ran=%v asked=%v", err, ran, asked)
	}
	// The journal breaks while the change is prepared.
	_ = os.Remove(journal.File(m.cfg.Dir))
	err = l.Act(bg, "x", "y", func(context.Context) error {
		return os.WriteFile(journal.File(m.cfg.Dir), []byte("nonsense\n"), 0o600)
	}, func(context.Context) error { ran = true; return nil })
	if err == nil || ran {
		t.Fatalf("err=%v ran=%v", err, ran)
	}
	if f, err := m.readFence("host.node1"); err != nil || f.Open != nil {
		t.Fatalf("work that never began is open: %+v %v", f, err)
	}
}

// The end cannot be written. The next owner must look at the state.
func TestEndNotRecorded(t *testing.T) {
	st, dir, asked := newStore(), t.TempDir(), 0
	m := program(st, dir, "node1", func(context.Context, Work) (string, error) { asked++; return "active", nil })
	r := m.Resource("host.node1")
	l := must(t, r)
	saved := []byte(nil)
	if err := l.Act(bg, "restart", "db", nil, func(context.Context) error {
		saved, _ = os.ReadFile(journal.File(dir))
		return os.WriteFile(journal.File(dir), []byte("nonsense\n"), 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	l.Release()
	if _, err := r.Acquire(bg, "x"); err == nil {
		t.Fatal("went on without the journal")
	}
	_ = os.WriteFile(journal.File(dir), saved, 0o600)
	must(t, r)
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	one(t, m, "started", "settled")
}

// The crash came after the end was recorded, but before the note on the resource was removed.
func TestEndedWorkIsNotAskedAgain(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	m := program(st, dir, "node1", nil)
	r := m.Resource("host.node1")
	l := must(t, r)
	var open fence
	if err := l.Act(bg, "restart", "db", nil, func(context.Context) (err error) { open, err = m.readFence("host.node1"); return }); err != nil {
		t.Fatal(err)
	}
	l.Release()
	if err := m.writeFence("host.node1", open); err != nil || open.Open == nil {
		t.Fatal(open, err)
	}
	m.Reconcile(bg, "host.")
	one(t, m, "started", "ok")
	if n := m.open("host."); len(n) != 0 {
		t.Fatal("still open", n)
	}
}

// A crash between writeFence(f.Open) and journal.Add(Started) never ran the effect and must not emit an orphan Settled.
func TestCrashBeforeJournalStartLeavesNoOrphanSettled(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	m := program(st, dir, "node1", func(context.Context, Work) (string, error) { return "active", nil })
	if err := m.writeFence("host.node1", fence{
		Epoch: 1,
		ID:    "crash-1",
		Open:  &Work{ID: protocol.NewIncidentID(), Epoch: 1, Op: "restart", Target: "db", Since: time.Now().UTC()},
	}); err != nil {
		t.Fatal(err)
	}
	l := must(t, m.Resource("host.node1"))
	if err := l.Act(bg, "restart", "db", nil, nothing); err != nil {
		t.Fatal(err)
	}
	one(t, m, "started", "ok")
}

// Somebody has moved the damaged journal away while a change was under way. The note on the resource still has it.
func TestMovedJournalDoesNotFreeRunningWork(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	still, asked := errors.New("systemd job 7 is running"), 0
	m := program(st, dir, "node1", func(_ context.Context, w Work) (string, error) {
		if asked++; w.Op != "update" || w.Target != "rhizod-update.service" {
			t.Errorf("asked about %+v", w)
		}
		return "active", still
	})
	if err := m.writeFence("host.node1", fence{Epoch: 1, ID: "update-1",
		Open: &Work{ID: protocol.NewIncidentID(), Epoch: 1, Op: "update", Target: "rhizod-update.service", Since: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	r := m.Resource("host.node1")
	if _, err := r.Acquire(bg, "restart"); !errors.Is(err, ErrUnsettled) || asked == 0 {
		t.Fatalf("asked %d times, got %v", asked, err)
	}
	if n := m.open("host."); len(n) != 1 {
		t.Fatal("no longer open", n)
	}
	still = nil
	must(t, r)
	if got := results(t, m); len(got) != 0 || len(m.open("host.")) != 0 {
		t.Fatal("a record without a start, or still open", got)
	}
}

func TestReconcileLeavesOthersAlone(t *testing.T) {
	st, dir := newStore(), t.TempDir()
	m := program(st, dir, "node1", func(context.Context, Work) (string, error) { t.Error("judged work under way"); return "", nil })
	l := must(t, m.Resource("host.node1"))
	if err := l.Act(bg, "x", "y", nil, func(context.Context) error {
		if len(m.open("host.")) != 1 || len(m.open("warden.")) != 0 {
			t.Error(m.open("host."), m.open("warden."))
		}
		program(st, dir, "node1", nil).Reconcile(bg, "host.")
		m.Reconcile(bg, "host.")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	one(t, m, "started", "ok")
}

// Two files with the same series cost a host all its metrics, so an executor next to a Warden needs series of its own.
func TestMetricsNameTheRole(t *testing.T) {
	seen := map[string]bool{}
	for role, prefix := range map[string]string{"execd": "host.", "warden": "warden."} {
		n := 0
		for _, l := range strings.Split(NewManager(nil, Config{Dir: t.TempDir()}).Metrics(role, prefix), "\n") {
			series, _, ok := strings.Cut(l, " ")
			if !ok || series == "#" {
				continue
			}
			if seen[series] || !strings.Contains(series, fmt.Sprintf("{role=%q}", role)) {
				t.Errorf("%s of %s", series, role)
			}
			seen[series] = true
			n++
		}
		if n != 5 {
			t.Errorf("%d series of %s", n, role)
		}
	}
}

// A hypervisor can take longer to go down than any other host. Its record must count for all of that time, also when it
// is not renewed any more, and end when the host lets go of it after the restart.
func TestLongTermAndLetGo(t *testing.T) {
	st := newStore()
	hyper := program(st, t.TempDir(), "hv1", nil)
	l, err := hyper.Instance("hv1", "guest1").For(25*time.Minute).Acquire(bg, "restart")
	if err != nil {
		t.Fatal(err)
	}
	id := l.ID()
	l.Abandon()

	guest := program(st, t.TempDir(), "guest1", nil)
	at := time.Now()
	clock := at
	guest.now = func() time.Time { return clock }
	try := func() error {
		l, err := guest.Host("guest1", "hv1").Acquire(bg, "update")
		l.Release()
		return err
	}
	for _, m := range []int{0, 5, 11, 24} {
		clock = at.Add(time.Duration(m) * time.Minute)
		if err := try(); !errors.Is(err, ErrBusy) {
			t.Fatalf("after %d minutes: %v", m, err)
		}
	}
	if rec, held, err := guest.OnInstance("hv1", "guest1"); err != nil || !held || rec.Owner != "hv1" || rec.Purpose != "restart" {
		t.Fatalf("%+v %v %v", rec, held, err)
	}
	r := hyper.Instance("hv1", "guest1")
	if err := r.LetGo("another"); err != nil || !errors.Is(try(), ErrBusy) {
		t.Fatalf("let go of a record that is not its own: %v", err)
	}
	if err := r.LetGo(id); err != nil || try() != nil {
		t.Fatalf("still held after the restart: %v", err)
	}

	// A crash without a restart ends too.
	if l, err = r.For(25*time.Minute).Acquire(bg, "restart"); err != nil {
		t.Fatal(err)
	}
	l.Abandon()
	if !errors.Is(try(), ErrBusy) {
		t.Fatal("not held")
	}
	clock = clock.Add(26 * time.Minute)
	if err := try(); err != nil {
		t.Fatalf("held for ever: %v", err)
	}
}

func TestFurtherPeers(t *testing.T) {
	st := newStore()
	broker := must(t, program(st, t.TempDir(), "node1", nil).Host("node1", "hv2"))
	r := program(st, t.TempDir(), "hv1", nil).Down("hv1", "", []string{"hv1", "hv2"}).Also("node1", "hv1")
	if _, err := r.Acquire(bg, "restart"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	broker.Release()
	l, err := r.For(20*time.Minute).Acquire(bg, "restart")
	if err != nil {
		t.Fatal(err)
	}
	if got := st.record("host.hv1").TTL; got != 20*time.Minute {
		t.Errorf("term %s", got)
	}
	l.Release()
}
