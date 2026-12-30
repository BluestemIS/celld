package warden_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/warden"
)

// asking is a guest with a node that waits six seconds for the Warden, longer than the lease of a lost Warden lasts, and asks again ten seconds later.
type asking struct {
	*guest
	mu   sync.Mutex
	sent []*nats.Msg // every request on the wire
}

func newAsking(t *testing.T) *asking {
	a := &asking{guest: newGuest(t)}
	a.patience = 6 * time.Second
	a.install = func() error { a.scan(); return nil }
	sub, err := a.w.dnc.SubscribeAll(warden.SnapshotRequestSubject("node1"), func(m *nats.Msg) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.sent = append(a.sent, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return a
}

func (a *asking) requests() []*nats.Msg {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*nats.Msg(nil), a.sent...)
}

func (a *asking) asked(n int) {
	a.t.Helper()
	a.wait("requests", func() bool { return len(a.requests()) >= n })
}

func (a *asking) refused() {
	a.t.Helper()
	a.wait("the node gives up the request", func() bool { return strings.Contains(a.care(), `"owed"`) })
}

func (a *asking) snapshots() int {
	a.w.fake.mu.Lock()
	defer a.w.fake.mu.Unlock()
	return len(a.w.fake.createdSnaps)
}

// good waits for the end of the night: one update, nothing open and no rollback. No request has two snapshots. There can be
// more than least, because the executor refuses while the Warden still has its lease after the answer. Then the node asks
// again.
func (a *asking) good(least int) {
	a.t.Helper()
	a.wait("the update is good", a.result("ok"))
	a.settled()
	a.w.did(nothing)
	if a.updates.Load() != 1 || a.snapshots() < least {
		a.t.Errorf("%d updates, %d snapshots, want 1 and at least %d", a.updates.Load(), a.snapshots(), least)
	}
	a.w.fake.mu.Lock()
	defer a.w.fake.mu.Unlock()
	made := map[string]bool{}
	for _, name := range a.w.fake.createdSnaps {
		id := name[strings.LastIndex(name, "-")+1:] // the end of the request
		if made[id] {
			a.t.Errorf("two snapshots for the request %s: %v", id, a.w.fake.createdSnaps)
		}
		made[id] = true
	}
}

// first runs fn at the first snapshot only, before it is made.
func (a *asking) first(fn func()) {
	var once sync.Once
	save := a.w.fake.onCreate
	a.w.fake.onCreate = func() { save(); once.Do(fn) }
}

func TestLostRequest(t *testing.T) {
	a := newAsking(t)
	a.boot()
	a.asked(1)
	a.refused()
	a.w.start()
	begin := time.Now()
	a.wait("another snapshot request is granted", func() bool { return a.snapshots() > 0 })
	t.Logf("asked again and granted %s after the first request was given up", time.Since(begin).Round(100*time.Millisecond))
	a.good(1)
}

// The Warden has the snapshot, but its answer gets lost. It must hear that it is not needed, and then make a new one.
func TestLostAnswer(t *testing.T) {
	a := newAsking(t)
	a.first(func() { a.w.wnc.Close() })
	a.w.start()
	a.boot()
	a.refused()
	if st, why := state(a.w.dir, "node1"); st != warden.Armed {
		t.Fatalf("the Warden is %s (%s)", st, why)
	}
	a.w.stop()
	a.w.wnc = a.w.env.connect(t, "hv2")
	a.w.start()
	a.good(2)
}

func TestWardenRestartsDuringRequest(t *testing.T) {
	a := newAsking(t)
	stopped := make(chan struct{})
	a.first(func() {
		stop := a.w.stop
		go func() { stop(); close(stopped) }()
		time.Sleep(500 * time.Millisecond)
	})
	a.w.start()
	a.boot()
	a.refused()
	<-stopped
	if a.updates.Load() != 0 {
		t.Error("an update without an answer")
	}
	a.w.start()
	a.good(1)
}

// The snapshot takes longer than the node waits. The node reports while it is being made, and that must not be the end
// of its reports: the Warden would go back to this snapshot later.
func TestSlowSnapshot(t *testing.T) {
	a := newAsking(t)
	a.first(func() { time.Sleep(12 * time.Second) })
	a.w.start()
	a.boot()
	a.good(2)
}

// The lost request arrives after all, while the next one is in use.
func TestLateRequest(t *testing.T) {
	a := newAsking(t)
	inside, goOn := make(chan struct{}), make(chan struct{})
	a.install = func() error { close(inside); <-goOn; a.scan(); return nil }
	a.boot()
	a.refused()
	a.w.start()
	select {
	case <-inside:
	case <-time.After(45 * time.Second):
		t.Fatal("no update. " + a.care())
	}
	sent, before := a.requests(), a.snapshots()
	for _, m := range []*nats.Msg{sent[0], sent[len(sent)-1], sent[0]} { // the late one, the granted one again, the late one again
		publish(t, a.w.dnc, &nats.Msg{Subject: m.Subject, Header: m.Header, Data: m.Data})
	}
	time.Sleep(time.Second)
	if st, why := state(a.w.dir, "node1"); st != warden.Armed || a.snapshots() != before {
		t.Errorf("%d snapshots, before %d, the recovery is %s (%s)", a.snapshots(), before, st, why)
	}
	close(goOn)
	a.good(1)
}

// A yes to the first request arrives while the node waits for the answer to the second.
func TestLateAnswer(t *testing.T) {
	a := newAsking(t)
	a.boot()
	a.asked(2)
	key, err := gitops.LoadPrivateKey(a.w.env.privKeys["hv2"])
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := envelope.Receive[warden.SnapshotRequest](a.verifier(), envelope.SnapshotRequest, a.requests()[0])
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := envelope.Receive[warden.SnapshotRequest](a.verifier(), envelope.SnapshotRequest, a.requests()[1])
	if err != nil {
		t.Fatal(err)
	}
	if old.RequestID == next.RequestID {
		t.Fatal("the same request")
	}
	for _, subject := range []string{old.RequestID, next.RequestID} { // also where the node listens for the second
		m, err := envelope.NewSigner("hv2", envelope.Warden, key).Seal(envelope.SnapshotGrant, warden.SnapshotGrantSubject("hv2", subject),
			warden.SnapshotGrant{RequestID: old.RequestID, Hypervisor: "hv2", Instance: "node1", Approved: true, State: warden.Armed, Timestamp: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		publish(t, a.w.wnc, m)
	}
	time.Sleep(3 * time.Second)
	if a.updates.Load() != 0 || strings.Contains(a.care(), `"has_snapshot"`) {
		t.Fatalf("%d updates after the answer to an older request. %s", a.updates.Load(), a.care())
	}
	a.w.start()
	a.good(1)
}

func (a *asking) verifier() *envelope.Guard {
	g, err := envelope.NewGuard("test", "", a.w.env.trust)
	if err != nil {
		a.t.Fatal(err)
	}
	return g
}

// Without a Warden there is no update, and the requests end.
func TestWardenAway(t *testing.T) {
	a := newAsking(t)
	a.boot()
	a.asked(3)
	time.Sleep(22 * time.Second) // it gives up the third, and could ask again ten seconds later
	if n := len(a.requests()); n != 3 || a.updates.Load() != 0 {
		t.Errorf("%d requests, %d updates", n, a.updates.Load())
	}
}
