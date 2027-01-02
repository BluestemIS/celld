package kb

import (
	"context"
	"fmt"
	"strings"

	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// SyncReport summarizes the result of a Sync or Reindex operation.
type SyncReport struct {
	Added         int `json:"added"`
	Updated       int `json:"updated"`
	Unchanged     int `json:"unchanged"`
	Removed       int `json:"removed"`
	SkippedDrafts int `json:"skipped_drafts"`
}

// Sync validates dir (failing closed on secrets/canaries), upserts verified curated entries
// whose content hash changed (or all when reindex is true), and deletes Qdrant points for
// entries that are draft/deprecated/revoked or removed/renamed from dir.
func Sync(ctx context.Context, dir string, mc *memory.Client, scrubber *redact.Scrubber, reindex bool) (SyncReport, error) {
	if mc == nil {
		return SyncReport{}, fmt.Errorf("memory client is not configured")
	}
	entries, issues, err := LoadDir(dir, scrubber)
	if err != nil {
		return SyncReport{}, err
	}
	if len(issues) > 0 {
		var msgs []string
		for _, is := range issues {
			msgs = append(msgs, is.Error())
		}
		return SyncReport{}, fmt.Errorf("kb validation failed (%d issue(s)):\n- %s", len(issues), strings.Join(msgs, "\n- "))
	}

	curatedFilter := map[string]any{
		"must": []map[string]any{{
			"key":   "source",
			"match": map[string]any{"value": memory.SourceCurated},
		}},
	}
	existing, err := mc.ScrollAll(ctx, curatedFilter, 200)
	if err != nil {
		return SyncReport{}, fmt.Errorf("scroll curated points: %w", err)
	}
	existingByID := make(map[string]memory.Antibody, len(existing))
	for _, ab := range existing {
		existingByID[ab.ID] = ab
	}

	var rep SyncReport
	keepIDs := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.Status != StatusVerified {
			rep.SkippedDrafts++
			continue
		}
		ab, embedText := ToAntibody(e)
		keepIDs[ab.ID] = true
		prev, exists := existingByID[ab.ID]
		if !reindex && exists && prev.ContentHash == ab.ContentHash && prev.Status == StatusVerified && !prev.Revoked {
			rep.Unchanged++
			continue
		}
		if err := mc.Upsert(ctx, ab, embedText); err != nil {
			return rep, fmt.Errorf("upsert %s: %w", e.KBPath, err)
		}
		if exists {
			rep.Updated++
		} else {
			rep.Added++
		}
	}

	var staleIDs []string
	for id := range existingByID {
		if !keepIDs[id] {
			staleIDs = append(staleIDs, id)
		}
	}
	if len(staleIDs) > 0 {
		if err := mc.Delete(ctx, staleIDs); err != nil {
			return rep, fmt.Errorf("delete stale curated points: %w", err)
		}
		rep.Removed = len(staleIDs)
	}
	return rep, nil
}
