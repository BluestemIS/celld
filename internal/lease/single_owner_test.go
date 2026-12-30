package lease

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSingleOwnerRace verifies:
// Four competing writers (gitops, scheduler, ansible, rhizod-drift) concurrently race to acquire
// ownership over one file resource and its restart unit. Exactly one writer wins per round,
// no dual-owner overlap occurs, and after the winner releases, the next round grants cleanly.
func TestSingleOwnerRace(t *testing.T) {
	st := newStore()
	writers := []string{"gitops", "scheduler", "ansible", "rhizod-drift"}
	managers := make([]*Manager, len(writers))
	for i, w := range writers {
		managers[i] = NewManager(st, Config{
			Owner: w,
			Dir:   t.TempDir(),
			TTL:   5 * time.Second,
		})
	}

	const rounds = 5
	const fileRes = "file.node1.etc-demo-db-conf"
	const unitRes = "unit.node1.demo-db-service"

	for round := 0; round < rounds; round++ {
		var (
			wg      sync.WaitGroup
			wins    atomic.Int32
			winner  atomic.Value
			start   = make(chan struct{})
			held    *Lease
			heldMu  sync.Mutex
			inCrit  atomic.Int32
			overlap atomic.Bool
		)

		for i, m := range managers {
			wg.Add(1)
			go func(name string, mgr *Manager) {
				defer wg.Done()
				<-start
				r := mgr.Resource(fileRes, unitRes)
				l, err := r.Acquire(context.Background(), "race")
				if err != nil {
					return
				}
				if inCrit.Add(1) > 1 {
					overlap.Store(true)
				}
				wins.Add(1)
				winner.Store(name)
				heldMu.Lock()
				held = l
				heldMu.Unlock()
			}(writers[i], m)
		}

		close(start)
		wg.Wait()

		if overlap.Load() {
			t.Fatalf("round %d: concurrent dual ownership detected", round)
		}
		if got := wins.Load(); got != 1 {
			t.Fatalf("round %d: expected exactly 1 winning writer, got %d", round, got)
		}
		winName, _ := winner.Load().(string)

		// While the winner holds the lease, every other writer must be refused.
		for i, m := range managers {
			if writers[i] == winName {
				continue
			}
			if _, err := m.Resource(fileRes, unitRes).Acquire(context.Background(), "steal"); err == nil {
				t.Fatalf("round %d: non-owner %q acquired lease held by %q", round, writers[i], winName)
			}
		}

		heldMu.Lock()
		held.Release()
		heldMu.Unlock()
	}
}
