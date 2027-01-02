package kb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
)

func TestGCAndAuditAndCandidates(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	points := map[string]memory.Antibody{
		"cur-1": {ID: "cur-1", Source: memory.SourceCurated, Status: "verified", Outcome: "cured", Unit: "db.service", Title: "Known DB fix", Timestamp: now.Add(-400 * 24 * time.Hour)},
		"prov-old": {ID: "prov-old", Source: memory.SourceEpisodic, Status: "provisional", Outcome: "cured", Host: "h1", Unit: "web.service", ErrorSig: "timeout", Timestamp: now.Add(-100 * time.Hour)},
		"fail-old": {ID: "fail-old", Source: memory.SourceEpisodic, Status: "relapsed", Outcome: "failed_attempt", Host: "h1", Unit: "web.service", ErrorSig: "boom", Timestamp: now.Add(-40 * 24 * time.Hour)},
		"epi-old": {ID: "epi-old", Source: memory.SourceEpisodic, Status: "verified", Outcome: "cured", Host: "h1", Unit: "old.service", ErrorSig: "stale", Timestamp: now.Add(-200 * 24 * time.Hour)},
		"dup-1": {ID: "dup-1", Source: memory.SourceEpisodic, Status: "verified", Outcome: "cured", Host: "h1", Unit: "api.service", ErrorSig: "Conn  Refused", SeenCount: 1, Timestamp: now.Add(-48 * time.Hour)},
		"dup-2": {ID: "dup-2", Source: memory.SourceEpisodic, Status: "verified", Outcome: "cured", Host: "h1", Unit: "api.service", ErrorSig: "conn refused", SeenCount: 2, Timestamp: now.Add(-2 * time.Hour), RecalledIDs: []string{"cur-1"}},
		"bad-1": {ID: "bad-1", Source: memory.SourceEpisodic, Status: "relapsed", Outcome: "failed_attempt", Host: "h2", Unit: "db.service", ErrorSig: "still broken", Timestamp: now.Add(-1 * time.Hour), RecalledIDs: []string{"cur-1"}},
		"bad-2": {ID: "bad-2", Source: memory.SourceEpisodic, Status: "", Outcome: "failed_attempt", Host: "h3", Unit: "db.service", ErrorSig: "still broken", Timestamp: now.Add(-1 * time.Hour), RecalledIDs: []string{"cur-1"}},
	}

	var deleted []string
	updated := make(map[string]map[string]any)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/points/scroll"):
			var list []map[string]any
			for id, ab := range points {
				list = append(list, map[string]any{"id": id, "payload": ab})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"points": list}})
		case strings.HasSuffix(r.URL.Path, "/points/payload"):
			var req struct {
				Points  []string       `json:"points"`
				Payload map[string]any `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, id := range req.Points {
				updated[id] = req.Payload
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case strings.HasSuffix(r.URL.Path, "/points/delete"):
			var req struct {
				Points []string `json:"points"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			deleted = append(deleted, req.Points...)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mc := memory.NewQdrantOnly(memory.Config{
		Gate:       authority.New("kb", authority.Enforce),
		QdrantURL:  srv.URL,
		Collection: "rhizod_antibodies",
	})

	// Dry-run GC must not mutate.
	dry, err := GC(context.Background(), mc, GCOptions{DryRun: true, Now: now})
	if err != nil {
		t.Fatalf("dry-run GC: %v", err)
	}
	if dry.SkippedCurated != 1 || dry.ExpiredProv != 1 || dry.ExpiredFailed != 1 || dry.ExpiredEpisodic != 1 || dry.Deduped != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}
	if len(deleted) != 0 || len(updated) != 0 {
		t.Fatalf("dry-run mutated qdrant: deleted=%v updated=%v", deleted, updated)
	}

	// Live GC deletes expired/duplicate episodic points, leaves cur-1 alone, merges seen_count.
	rep, err := GC(context.Background(), mc, GCOptions{Now: now})
	if err != nil {
		t.Fatalf("live GC: %v", err)
	}
	if len(rep.DeletedIDs) != 4 {
		t.Fatalf("expected 4 deleted IDs, got %v", rep.DeletedIDs)
	}
	for _, id := range deleted {
		if id == "cur-1" {
			t.Fatalf("curated entry cur-1 must never be deleted")
		}
	}
	if got := updated["dup-2"]["seen_count"]; got != float64(3) {
		t.Fatalf("expected keeper dup-2 seen_count=3, got %v", got)
	}

	// Audit flags cur-1 as suspect (2 bad out of 3 citations).
	auditRep, err := Audit(context.Background(), mc)
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}
	if len(auditRep.Suspect) != 1 || auditRep.Suspect[0].ID != "cur-1" || auditRep.Suspect[0].CitedTotal != 3 {
		t.Fatalf("expected cur-1 suspect with 3 citations, got %+v", auditRep.Suspect)
	}

	// Candidates excludes already-promoted entries, curated, and relapsed groups.
	kbDir := t.TempDir()
	entryDir := filepath.Join(kbDir, "api.service")
	if err := os.MkdirAll(entryDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cands, err := Candidates(context.Background(), mc, kbDir, redact.Default, 2)
	if err != nil {
		t.Fatalf("Candidates: %v", err)
	}
	if len(cands) != 1 || cands[0].Unit != "api.service" || cands[0].Verified != 2 {
		t.Fatalf("expected api.service candidate with verified=2, got %+v", cands)
	}
}
