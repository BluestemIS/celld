package kb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
)

func TestEntryRoundTripAndToAntibody(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	orig := Entry{
		Frontmatter: Frontmatter{
			ID:            "kb-demo-db-lock",
			SchemaVersion: 2,
			Title:         "Stale lockfile prevents startup",
			Status:        StatusVerified,
			Units:         []string{"demo-db.service"},
			Hosts:         []string{"node1"},
			Verdict:       "CHANGE",
			ManagedFiles:  []string{"/etc/demo/db.conf"},
			Symptoms:      []string{"fatal: lock file already exists"},
			Tags:          []string{"storage"},
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		Problem:      "demo-db fails after crash.",
		RootCause:    "recover_stale_lock is false.",
		Fix:          strings.Repeat("Set recover_stale_lock = true. ", 80),
		Verification: "HTTP 200 on /healthz.",
	}
	raw, err := Render(orig)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse("demo-db.service/stale-lock.md", raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != orig.ID || parsed.Title != orig.Title || parsed.Status != orig.Status || parsed.Verdict != orig.Verdict {
		t.Fatalf("round-trip mismatch: %+v", parsed.Frontmatter)
	}
	if parsed.RootCause != orig.RootCause || parsed.Problem != orig.Problem || parsed.Verification != orig.Verification {
		t.Fatalf("section mismatch: problem=%q root=%q verif=%q", parsed.Problem, parsed.RootCause, parsed.Verification)
	}
	ab, embedText := ToAntibody(parsed)
	if ab.ID != PointID("demo-db.service/stale-lock.md") || ab.ID != PointID("demo-db.service/stale-lock.md") {
		t.Fatalf("non-deterministic PointID: %s", ab.ID)
	}
	if ab.Source != memory.SourceCurated || ab.Unit != "demo-db.service" || ab.ContentHash == "" {
		t.Fatalf("unexpected antibody mapping: %+v", ab)
	}
	if len(embedText) > MaxEmbedBytes+3 {
		t.Fatalf("embedText exceeded cap: %d", len(embedText))
	}
	if strings.Contains(embedText, "Set recover_stale_lock = true.") {
		t.Fatalf("expected problem-focused embedText without long Fix prose")
	}
}

func TestValidateBlocksSecretsAndCanariesAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	sc := redact.New("CANARY-XYZ-999")

	good := `---
id: kb-dup
title: Good entry
status: verified
units: [demo.service]
---

## Problem & Symptoms
Timeout connecting.
`
	dup := strings.Replace(good, "Good entry", "Dup entry", 1)
	secret := `---
id: kb-secret
title: Secret entry
status: verified
units: [demo.service]
---

## Fix
Use password=myrealpassword12345
`
	canary := `---
id: kb-canary
title: Canary entry
status: verified
units: [demo.service]
---

## Problem & Symptoms
CANARY-XYZ-999
`
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("README.md", "# Ignored readme\n")
	mustWrite("a/one.md", good)
	mustWrite("a/two.md", dup)
	mustWrite("b/secret.md", secret)
	mustWrite("b/canary.md", canary)

	issues, err := Validate(dir, sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 3 {
		t.Fatalf("expected 3 issues (dup, secret, canary), got %d: %+v", len(issues), issues)
	}
	joined := ""
	for _, is := range issues {
		joined += is.Error() + "\n"
	}
	for _, want := range []string{"duplicate id", "secret/canary check failed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected issue containing %q, got:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "myrealpassword12345") {
		t.Fatalf("validator leaked raw secret in error message:\n%s", joined)
	}
}

func TestSyncIncrementalPruneAndReindex(t *testing.T) {
	dir := t.TempDir()
	entryPath := filepath.Join(dir, "demo.service", "lock.md")
	draftPath := filepath.Join(dir, "demo.service", "draft.md")
	if err := os.MkdirAll(filepath.Dir(entryPath), 0o755); err != nil {
		t.Fatal(err)
	}
	verifiedEntry := `---
id: kb-lock
title: Lock issue
status: verified
units: [demo.service]
verdict: RESTART
---

## Problem & Symptoms
lock file exists
`
	draftEntry := `---
id: kb-draft
title: Draft entry
status: draft
units: [demo.service]
---

## Problem & Symptoms
pending review
`
	if err := os.WriteFile(entryPath, []byte(verifiedEntry), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(draftPath, []byte(draftEntry), 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	store := map[string]memory.Antibody{}
	embedCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/embeddings":
			embedCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0.1, 0.2}}},
			})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/collections/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			if strings.Contains(r.URL.Path, "/points") {
				return
			}
		case strings.HasSuffix(r.URL.Path, "/points/scroll"):
			var pts []map[string]any
			for id, ab := range store {
				pts = append(pts, map[string]any{"id": id, "payload": ab})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{"points": pts, "next_page_offset": nil},
			})
		case strings.Contains(r.URL.Path, "/points/delete"):
			var req struct {
				Points []string `json:"points"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, id := range req.Points {
				delete(store, id)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Wrap store capture cleanly with a dedicated handler for /points upsert.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/embeddings":
			embedCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0.1, 0.2}}},
			})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/points"):
			var req struct {
				Points []struct {
					ID      string          `json:"id"`
					Payload memory.Antibody `json:"payload"`
				} `json:"points"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, p := range req.Points {
				store[p.ID] = p.Payload
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/collections/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case strings.HasSuffix(r.URL.Path, "/points/scroll"):
			var pts []map[string]any
			for id, ab := range store {
				pts = append(pts, map[string]any{"id": id, "payload": ab})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{"points": pts, "next_page_offset": nil},
			})
		case strings.Contains(r.URL.Path, "/points/delete"):
			var req struct {
				Points []string `json:"points"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, id := range req.Points {
				delete(store, id)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	})

	mc := memory.New(memory.Config{
		Gate:       authority.New("kb", authority.Enforce),
		Enabled:    true,
		QdrantURL:  srv.URL,
		EmbedURL:   srv.URL + "/v1/embeddings",
		Collection: "rhizod_antibodies",
	})

	// 1. Initial sync adds verified, skips draft.
	r1, err := Sync(context.Background(), dir, mc, redact.Default, false)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Added != 1 || r1.SkippedDrafts != 1 || r1.Removed != 0 {
		t.Fatalf("unexpected first sync report: %+v", r1)
	}

	// 2. Second sync skips unchanged without embedding.
	before := embedCalls
	r2, err := Sync(context.Background(), dir, mc, redact.Default, false)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Unchanged != 1 || embedCalls != before {
		t.Fatalf("expected unchanged skip without embed, got %+v embeds=%d->%d", r2, before, embedCalls)
	}

	// 3. Reindex re-embeds even when hash matches.
	r3, err := Sync(context.Background(), dir, mc, redact.Default, true)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Updated != 1 || embedCalls != before+1 {
		t.Fatalf("expected reindex update, got %+v", r3)
	}

	// 4. Changing status to revoked removes it from Qdrant.
	if err := os.WriteFile(entryPath, []byte(strings.Replace(verifiedEntry, "status: verified", "status: revoked", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	r4, err := Sync(context.Background(), dir, mc, redact.Default, false)
	if err != nil {
		t.Fatal(err)
	}
	if r4.Removed != 1 || len(store) != 0 {
		t.Fatalf("expected revoked entry deleted, got %+v store=%d", r4, len(store))
	}
}

func TestPromoteRedactsAndPreventsTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"id": "ab-../../evil",
				"payload": memory.Antibody{
					ID:          "ab-../../evil",
					Unit:        "../../etc",
					ErrorSig:    "fatal: auth password=supersecret",
					RootCause:   "bad token=tok123456",
					FixSummary:  "rotate key",
					Verdict:     "CHANGE",
					ChangedFiles: []string{"/etc/demo/db.conf"},
				},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	mc := memory.NewQdrantOnly(memory.Config{QdrantURL: srv.URL, Collection: "rhizod_antibodies"})
	outPath, err := Promote(context.Background(), mc, redact.Default, "ab-../../evil", dir, false)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(dir, outPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("promote escaped kb dir: %s (rel=%s)", outPath, rel)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "supersecret") || strings.Contains(text, "tok123456") {
		t.Fatalf("promote leaked secret:\n%s", text)
	}
	if !strings.Contains(text, "status: draft") {
		t.Fatalf("expected status: draft in promoted entry:\n%s", text)
	}
}
