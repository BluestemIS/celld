package memory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
)

func TestStoreAndRecall(t *testing.T) {
	var stored map[string]any
	var updatedPayload map[string]any
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"embedding": []float32{0.1, 0.2, 0.3}}},
		})
	}))
	defer embedSrv.Close()

	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/collections/rhizod_antibodies":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":true}`))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/points"):
			_ = json.NewDecoder(r.Body).Decode(&stored)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/points/payload"):
			_ = json.NewDecoder(r.Body).Decode(&updatedPayload)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/points/search"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{{
					"id":    "01a29f4a-0000-7000-8000-000000000001",
					"score": 0.91,
					"payload": map[string]any{
						"host":        "node1",
						"unit":        "demo-db.service",
						"outcome":     "cured",
						"fix_summary": "Set BROKEN_FLAG=0",
					},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer qdrantSrv.Close()

	c := New(Config{
		Gate:       authority.New("serve", authority.Enforce),
		Enabled:    true,
		QdrantURL:  qdrantSrv.URL,
		Collection: "rhizod_antibodies",
		EmbedURL:   embedSrv.URL,
		EmbedModel: "nomic",
		VectorSize: 3,
		TopK:       3,
		MinScore:   0.5,
	})
	if err := c.Store(context.Background(), Antibody{
		Host:       "node1",
		Unit:       "demo-db.service",
		ErrorSig:   "BROKEN_FLAG=1 exit 1",
		FixSummary: "Set BROKEN_FLAG=0",
		Outcome:    "cured",
	}); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if stored == nil {
		t.Fatal("expected Qdrant upsert payload")
	}
	hits, err := c.Recall(context.Background(), "demo-db.service failed")
	if err != nil {
		t.Fatalf("Recall: %v", err)
	}
	if len(hits) != 1 || hits[0].Score < 0.9 || hits[0].Antibody.Outcome != "cured" {
		t.Fatalf("unexpected Recall hits: %+v", hits)
	}
	now := time.Now().UTC()
	if err := c.UpdateStatus(context.Background(), "01a29f4a-0000-7000-8000-000000000001", "cured", "verified", &now); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}
	if updatedPayload == nil {
		t.Fatal("expected Qdrant payload update request")
	}
	pl, ok := updatedPayload["payload"].(map[string]any)
	if !ok || pl["outcome"] != "cured" || pl["status"] != "verified" || pl["verified_at"] == nil {
		t.Fatalf("unexpected payload update body: %+v", updatedPayload)
	}
}

func TestPassiveMemory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/embeddings":
			_, _ = w.Write([]byte(`{"data":[{"embedding":[1]}]}`))
		case "/collections/test/points/search":
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := New(Config{
		Gate: authority.New("serve", authority.Observe), Enabled: true, Collection: "test", VectorSize: 1, EmbedURL: srv.URL + "/embeddings", QdrantURL: srv.URL})
	ctx := context.Background()
	if _, err := c.Recall(ctx, "test"); err == nil {
		t.Fatal("missing collection")
	}
	if c.Store(ctx, Antibody{}) == nil || c.UpdateStatus(ctx, "fixture", "failed", "relapsed", nil) == nil {
		t.Fatal("write allowed")
	}
}
