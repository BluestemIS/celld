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

func TestRecallUnitBoostAndDecayAndIndexes(t *testing.T) {
	now := time.Now().UTC()
	var indexFields []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/index"):
			var req struct {
				FieldName string `json:"field_name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			indexFields = append(indexFields, req.FieldName)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/collections/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case r.URL.Path == "/v1/embeddings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0.1, 0.2}}},
			})
		case strings.HasSuffix(r.URL.Path, "/points/search"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{
					{
						"id":    "same-unit",
						"score": 0.60,
						"payload": Antibody{
							ID: "same-unit", Source: SourceEpisodic, Status: "verified", Outcome: "cured",
							Unit: "db.service", Timestamp: now,
						},
					},
					{
						"id":    "other-unit",
						"score": 0.63,
						"payload": Antibody{
							ID: "other-unit", Source: SourceEpisodic, Status: "verified", Outcome: "cured",
							Unit: "web.service", Timestamp: now,
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Config{
		Gate:       authority.New("kb", authority.Enforce),
		Enabled:    true,
		QdrantURL:  srv.URL,
		Collection: "rhizod_antibodies",
		EmbedURL:   srv.URL + "/v1/embeddings",
		TopK:       3,
		MinScore:   0.55,
	})

	if err := c.EnsureCollection(context.Background()); err != nil {
		t.Fatalf("EnsureCollection: %v", err)
	}
	if len(indexFields) < 6 {
		t.Fatalf("expected >=6 payload indexes, got %v", indexFields)
	}

	rr, err := c.RecallForTarget(context.Background(), "connection refused", "h1", "db.service")
	if err != nil {
		t.Fatalf("RecallForTarget: %v", err)
	}
	if len(rr.Remedies) != 2 || rr.Remedies[0].ID != "same-unit" {
		t.Fatalf("expected same-unit boosted above other-unit, got %+v", rr.Remedies)
	}

	// Curated never decays; episodic older than 120d decays.
	old := now.Add(-150 * 24 * time.Hour)
	curScore := applyBoostForTarget(0.70, Antibody{Source: SourceCurated, Status: "verified", Timestamp: old}, "", now)
	if curScore < 0.79 {
		t.Fatalf("curated entry should not decay, got %.3f", curScore)
	}
	epiFresh := applyBoostForTarget(0.70, Antibody{Source: SourceEpisodic, Status: "verified", Timestamp: now}, "", now)
	epiOld := applyBoostForTarget(0.70, Antibody{Source: SourceEpisodic, Status: "verified", Timestamp: old}, "", now)
	if !(epiOld < epiFresh) {
		t.Fatalf("expected old episodic score %.3f < fresh %.3f", epiOld, epiFresh)
	}
}
