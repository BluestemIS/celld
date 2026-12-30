package opik

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"
)

var uuidV7Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewUUIDv7AndClient(t *testing.T) {
	id1 := NewUUIDv7()
	id2 := NewUUIDv7()
	if !uuidV7Re.MatchString(id1) {
		t.Fatalf("invalid UUIDv7: %s", id1)
	}
	if id1 == id2 {
		t.Fatalf("expected unique UUIDv7 values")
	}

	var mu sync.Mutex
	seen := make(map[string]map[string]any)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode %s: %v", r.URL.Path, err)
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		seen[r.URL.Path] = payload
		mu.Unlock()
		w.WriteHeader(201)
	}))
	defer srv.Close()

	c, err := New(Config{URL: srv.URL, Project: "rhizod-test"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	c.CreateTrace(context.Background(), Trace{
		ID:        id1,
		Name:      "node1:demo-db.service",
		StartTime: now,
		EndTime:   &now,
		Input:     map[string]any{"host": "node1"},
		Tags:      []string{"node1"},
	})
	cost := 0.0012
	c.CreateSpan(context.Background(), Span{
		TraceID:            id1,
		Name:               "node3:inhibited:demo-app.service",
		Type:               "guardrail",
		StartTime:          now,
		EndTime:            &now,
		Usage:              map[string]int{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
		TotalEstimatedCost: &cost,
	})

	mu.Lock()
	defer mu.Unlock()
	tr, ok := seen["/v1/private/traces"]
	if !ok {
		t.Fatal("missing trace POST")
	}
	if tr["id"] != id1 || tr["project_name"] != "rhizod-test" {
		t.Fatalf("unexpected trace payload: %+v", tr)
	}
	sp, ok := seen["/v1/private/spans"]
	if !ok {
		t.Fatal("missing span POST")
	}
	if sp["trace_id"] != id1 || sp["type"] != "guardrail" {
		t.Fatalf("unexpected span payload: %+v", sp)
	}
}
