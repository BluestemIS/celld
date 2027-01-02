package ambassador

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
)

func TestAmbassadorKBHintsAndFailOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/embeddings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0.1, 0.2}}},
			})
		case strings.HasSuffix(r.URL.Path, "/points/search"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{
					{"id": "cur-1", "score": 0.80, "payload": memory.Antibody{ID: "cur-1", Source: memory.SourceCurated, KBPath: "demo-db.service/stale-lock.md", Title: "Stale lockfile", Unit: "demo-db.service", Outcome: "cured", Status: "verified"}},
					{"id": "prov-1", "score": 0.90, "payload": memory.Antibody{ID: "prov-1", Source: memory.SourceEpisodic, Unit: "demo-db.service", Outcome: "cured", Status: "provisional", RootCause: "unverified"}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	amb := New(Config{
		Host:             "ambassador",
		DigestLogFile:    t.TempDir() + "/digests.jsonl",
		QdrantURL:        srv.URL,
		QdrantCollection: "rhizod_antibodies",
		KBRecallEnabled:  true,
		EmbedURL:         srv.URL + "/v1/embeddings",
		MinScore:         0.55,
	}, nil)

	hints := amb.lookupKBHints([]string{"demo-db.service"}, []DigestEvent{
		{Timestamp: time.Now().UTC(), Host: "node1", Event: "t2_failed", Unit: "demo-db.service", Detail: "fatal: lock file exists"},
	})
	if len(hints) != 1 || hints[0].KBPath != "demo-db.service/stale-lock.md" {
		t.Fatalf("expected only verified/curated hint, got %+v", hints)
	}

	// Fail open when Qdrant/embedder errors.
	srv.Close()
	if got := amb.lookupKBHints([]string{"demo-db.service"}, []DigestEvent{{Detail: "boom"}}); len(got) != 0 {
		t.Fatalf("expected nil hints on failure, got %+v", got)
	}
}

func TestAmbassadorShutdownFlushSkipsKBRecall(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called during shutdownFlush", http.StatusInternalServerError)
	}))
	defer srv.Close()

	logPath := filepath.Join(t.TempDir(), "digests.jsonl")
	amb := New(Config{
		Host:             "ambassador",
		DigestLogFile:    logPath,
		QdrantURL:        srv.URL,
		QdrantCollection: "rhizod_antibodies",
		KBRecallEnabled:  true,
		EmbedURL:         srv.URL + "/v1/embeddings",
		MinScore:         0.55,
	}, nil)

	amb.mu.Lock()
	amb.threads["inc-shutdown"] = &thread{
		incidentID: "inc-shutdown",
		events: []DigestEvent{
			{Timestamp: time.Now().UTC(), Host: "node1", Event: "escalated", Unit: "demo-db.service", Detail: "still failing"},
		},
	}
	amb.mu.Unlock()

	amb.shutdownFlush()

	if got := hits.Load(); got != 0 {
		t.Fatalf("shutdownFlush made %d KB recall HTTP requests, want 0", got)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read digest log: %v", err)
	}
	var digest IncidentDigest
	if err := json.Unmarshal(raw, &digest); err != nil {
		t.Fatalf("unmarshal digest: %v", err)
	}
	if len(digest.KBHints) != 0 {
		t.Fatalf("expected no KBHints on shutdown flush, got %+v", digest.KBHints)
	}
}
