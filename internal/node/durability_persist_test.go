package node

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/memory"
)

func TestDurabilityPersistsAcrossRestartAndRetriesOnError(t *testing.T) {
	var failNext atomic.Bool
	failNext.Store(true)
	var updates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/points/payload") {
			updates.Add(1)
			if failNext.Load() {
				http.Error(w, "qdrant unavailable", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	origTrial := trialTime
	trialTime = 15 * time.Millisecond
	defer func() { trialTime = origTrial }()

	sys := &stubSys{state: "active"}
	n1, nc, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	cfg := n1.cfg
	cfg.Memory = memory.Config{
		Enabled:    true,
		QdrantURL:  srv.URL,
		EmbedURL:   srv.URL + "/v1/embeddings",
		Collection: "rhizod_antibodies",
		Gate:       nc.Gate(),
	}
	n1.mem = memory.New(cfg.Memory)
	n1.mu.Lock()
	n1.pendingDurability["demo-db.service"] = &durabilityWatch{
		AntibodyID: "ab-1",
		IncidentID: "inc-1",
		Unit:       "demo-db.service",
		StartedAt:  time.Now().UTC().Add(-2 * time.Minute),
		VerifyAt:   time.Now().UTC().Add(-1 * time.Second),
	}
	n1.saveDurabilityLocked()
	n1.mu.Unlock()

	// Restart node without GitOps.AutoPropose enabled.
	n2 := New(cfg, nc, sys, nil)
	n2.mu.Lock()
	w, ok := n2.pendingDurability["demo-db.service"]
	n2.mu.Unlock()
	if !ok || w.AntibodyID != "ab-1" {
		t.Fatalf("expected durability watch restored across restart, got ok=%v w=%+v", ok, w)
	}
	if !w.VerifyAt.After(time.Now().UTC()) {
		t.Fatalf("expected post-restart grace floor on VerifyAt, got %v", w.VerifyAt)
	}

	// Wait past grace floor; first UpdateStatus fails so watch must be kept.
	time.Sleep(25 * time.Millisecond)
	n2.handleHealthy(context.Background(), cfg.Units[0])
	n2.mu.Lock()
	_, stillPresent := n2.pendingDurability["demo-db.service"]
	n2.mu.Unlock()
	if !stillPresent {
		t.Fatalf("expected watch retained after transient UpdateStatus error")
	}

	// Second attempt succeeds and clears watch.
	failNext.Store(false)
	n2.handleHealthy(context.Background(), cfg.Units[0])
	n2.mu.Lock()
	_, stillPresent = n2.pendingDurability["demo-db.service"]
	n2.mu.Unlock()
	if stillPresent {
		t.Fatalf("expected watch cleared after UpdateStatus succeeded")
	}
	if updates.Load() < 2 {
		t.Fatalf("expected at least 2 UpdateStatus attempts, got %d", updates.Load())
	}
}
