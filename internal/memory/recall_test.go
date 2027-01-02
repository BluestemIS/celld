package memory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
)

func TestClassifyDispositions(t *testing.T) {
	cases := []struct {
		name     string
		ab       Antibody
		host     string
		wantDisp Disposition
		wantWhy  string
	}{
		{"legacy cured", Antibody{ID: "1", Outcome: "cured"}, "node1", DispositionRemedy, ""},
		{"verified cured", Antibody{ID: "2", SchemaVersion: 2, Outcome: "cured", Status: "verified"}, "node1", DispositionRemedy, ""},
		{"provisional cured", Antibody{ID: "3", SchemaVersion: 2, Outcome: "cured", Status: "provisional"}, "node1", DispositionRemedy, ""},
		{"curated matching host", Antibody{ID: "4", SchemaVersion: 2, Source: SourceCurated, Hosts: []string{"node1"}, Outcome: "cured", Status: "verified"}, "node1", DispositionRemedy, ""},
		{"curated wrong host", Antibody{ID: "5", SchemaVersion: 2, Source: SourceCurated, Hosts: []string{"node2"}, Outcome: "cured", Status: "verified"}, "node1", DispositionQuarantined, "host_scope_mismatch"},
		{"revoked bool", Antibody{ID: "6", SchemaVersion: 2, Outcome: "cured", Status: "verified", Revoked: true}, "node1", DispositionQuarantined, "revoked"},
		{"revoked status", Antibody{ID: "7", SchemaVersion: 2, Outcome: "cured", Status: "revoked"}, "node1", DispositionQuarantined, "revoked"},
		{"deprecated status", Antibody{ID: "8", SchemaVersion: 2, Outcome: "cured", Status: "deprecated"}, "node1", DispositionQuarantined, "status_deprecated"},
		{"draft status", Antibody{ID: "9", SchemaVersion: 2, Outcome: "cured", Status: "draft"}, "node1", DispositionQuarantined, "status_draft"},
		{"future schema", Antibody{ID: "10", SchemaVersion: CurrentSchemaVersion + 1, Outcome: "cured", Status: "verified"}, "node1", DispositionQuarantined, "incompatible_schema"},
		{"relapsed anti-memory", Antibody{ID: "11", SchemaVersion: 2, Outcome: "cured", Status: "relapsed"}, "node1", DispositionAntiMemory, "relapsed"},
		{"failed attempt anti-memory", Antibody{ID: "12", SchemaVersion: 2, Outcome: "failed_attempt"}, "node1", DispositionAntiMemory, "failed_attempt"},
		{"invalid outcome", Antibody{ID: "13", SchemaVersion: 2, Outcome: "mystery"}, "node1", DispositionQuarantined, "invalid_outcome"},
	}
	for _, tc := range cases {
		disp, why := Classify(tc.ab, tc.host)
		if disp != tc.wantDisp || why != tc.wantWhy {
			t.Errorf("%s: got (%v, %q), want (%v, %q)", tc.name, disp, why, tc.wantDisp, tc.wantWhy)
		}
	}
}

func TestRecallBoostAndPartition(t *testing.T) {
	var seenThreshold float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/embeddings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0.1, 0.2}}},
			})
		case strings.HasSuffix(r.URL.Path, "/points/search"):
			var req struct {
				ScoreThreshold float64 `json:"score_threshold"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			seenThreshold = req.ScoreThreshold
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{
					{"id": "ep-1", "score": 0.56, "payload": Antibody{ID: "ep-1", Unit: "db", Outcome: "cured", Status: "provisional", FixSummary: "prov"}},
					{"id": "cur-1", "score": 0.49, "payload": Antibody{ID: "cur-1", Source: SourceCurated, Unit: "db", Outcome: "cured", Status: "verified", Title: "curated fix"}},
					{"id": "rev-1", "score": 0.99, "payload": Antibody{ID: "rev-1", Unit: "db", Outcome: "cured", Status: "verified", Revoked: true}},
					{"id": "fail-1", "score": 0.60, "payload": Antibody{ID: "fail-1", Unit: "db", Outcome: "failed_attempt", FixSummary: "bad try"}},
					{"id": "fail-2", "score": 0.58, "payload": Antibody{ID: "fail-2", Unit: "db", Outcome: "cured", Status: "relapsed", FixSummary: "relapsed try"}},
					{"id": "fail-3", "score": 0.57, "payload": Antibody{ID: "fail-3", Unit: "db", Outcome: "failed_attempt", FixSummary: "third fail"}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mc := New(Config{
		Enabled:    true,
		QdrantURL:  srv.URL,
		EmbedURL:   srv.URL + "/v1/embeddings",
		Collection: "test",
		TopK:       3,
		MinScore:   0.55,
	})
	rr, err := mc.RecallForHost(context.Background(), "db fatal", "node1")
	if err != nil {
		t.Fatal(err)
	}
	if seenThreshold < 0.38 || seenThreshold > 0.40 {
		t.Fatalf("expected raw threshold near 0.39 (0.55-0.16), got %f", seenThreshold)
	}
	if len(rr.Remedies) != 2 {
		t.Fatalf("expected 2 remedies (revoked excluded), got %d: %+v", len(rr.Remedies), rr.Remedies)
	}
	if rr.Remedies[0].ID != "cur-1" {
		t.Fatalf("expected boosted curated entry first (0.49+0.10=0.59 > 0.56), got %s (%.2f)", rr.Remedies[0].ID, rr.Remedies[0].Score)
	}
	if len(rr.Warnings) != 2 {
		t.Fatalf("expected anti-memory warnings capped at 2, got %d", len(rr.Warnings))
	}
}

func TestScrollAllPaginationAndRevoke(t *testing.T) {
	pages := 0
	var revokedPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/points/scroll"):
			pages++
			if pages == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{
						"points":           []map[string]any{{"id": "p1", "payload": Antibody{ID: "p1", Unit: "u1", Outcome: "cured"}}},
						"next_page_offset": "cursor-2",
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"points":           []map[string]any{{"id": "p2", "payload": Antibody{ID: "p2", Unit: "u2", Outcome: "cured"}}},
					"next_page_offset": nil,
				},
			})
		case strings.HasSuffix(r.URL.Path, "/points/payload"):
			var req struct {
				Payload map[string]any `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			revokedPayload = req.Payload
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mc := NewQdrantOnly(Config{
		Gate:       authority.New("kb", authority.Enforce),
		QdrantURL:  srv.URL,
		Collection: "test",
	})
	all, err := mc.ScrollAll(context.Background(), nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != "p1" || all[1].ID != "p2" {
		t.Fatalf("expected 2 paginated records, got %+v", all)
	}
	if err := mc.Revoke(context.Background(), "p1", "bad fix"); err != nil {
		t.Fatal(err)
	}
	if revokedPayload["revoked"] != true || revokedPayload["status"] != "revoked" || revokedPayload["revoked_reason"] != "bad fix" {
		t.Fatalf("unexpected revoke payload: %+v", revokedPayload)
	}
}
