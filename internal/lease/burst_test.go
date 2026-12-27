package lease

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestBurstScale130Clients verifies:
// 130 concurrent clients burst against the lease store over a shared target resource.
// Exactly one client may hold the lease at any time (zero dual-owner overlap),
// and the burst completes within the approved latency budget.
func TestBurstScale130Clients(t *testing.T) {
	const numClients = 130
	st := newStore()
	start := make(chan struct{})
	started := time.Now()

	var (
		wg      sync.WaitGroup
		active  atomic.Int32
		overlap atomic.Bool
		winners atomic.Int32
		denied  atomic.Int32
	)

	for i := 0; i < numClients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			mgr := NewManager(st, Config{
				Owner: fmt.Sprintf("client-%03d", id),
				Dir:   t.TempDir(),
				TTL:   5 * time.Second,
			})
			<-start
			l, err := mgr.Resource("shared.target").Acquire(context.Background(), "burst")
			if err != nil {
				denied.Add(1)
				return
			}
			if active.Add(1) > 1 {
				overlap.Store(true)
			}
			winners.Add(1)
			active.Add(-1)
			l.Release()
		}(i)
	}

	close(start)
	wg.Wait()
	elapsed := time.Since(started)

	if overlap.Load() {
		t.Fatal("concurrent dual ownership detected during 130-client burst")
	}
	if winners.Load() == 0 {
		t.Fatal("expected at least 1 winning client in 130-client burst")
	}
	if winners.Load()+denied.Load() != numClients {
		t.Fatalf("accounted clients=%d, want %d", winners.Load()+denied.Load(), numClients)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("130-client burst exceeded 10s budget: %s", elapsed)
	}
	t.Logf("130-client burst complete in %s: winners=%d denied=%d overlap=false", elapsed, winners.Load(), denied.Load())
}
