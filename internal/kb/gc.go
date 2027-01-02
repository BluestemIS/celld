package kb

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
)

// GCOptions controls episodic TTL pruning and deduplication.
type GCOptions struct {
	DryRun         bool
	Now            time.Time
	ProvisionalTTL time.Duration // default 72h
	FailedTTL      time.Duration // default 30d
	EpisodicTTL    time.Duration // default 180d
}

// GCReport summarizes actions taken (or planned when DryRun is true) by GC.
type GCReport struct {
	DryRun           bool     `json:"dry_run"`
	Scanned          int      `json:"scanned"`
	SkippedCurated   int      `json:"skipped_curated"`
	ExpiredProv      int      `json:"expired_provisional"`
	ExpiredFailed    int      `json:"expired_failed"`
	ExpiredEpisodic  int      `json:"expired_episodic"`
	Deduped          int      `json:"deduped"`
	DeletedIDs       []string `json:"deleted_ids,omitempty"`
	UpdatedKeepCount int      `json:"updated_keep_count"`
}

// GC compacts episodic points in Qdrant by pruning expired records and deduplicating
// identical (host, unit, normalized_error_sig, outcome, status) clusters while preserving
// the newest point with merged seen_count. Curated entries are never modified or deleted.
func GC(ctx context.Context, mc *memory.Client, opts GCOptions) (GCReport, error) {
	if mc == nil {
		return GCReport{}, fmt.Errorf("memory client is not configured")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.ProvisionalTTL <= 0 {
		opts.ProvisionalTTL = 72 * time.Hour
	}
	if opts.FailedTTL <= 0 {
		opts.FailedTTL = 30 * 24 * time.Hour
	}
	if opts.EpisodicTTL <= 0 {
		opts.EpisodicTTL = 180 * 24 * time.Hour
	}

	all, err := mc.ScrollAll(ctx, nil, 200)
	if err != nil {
		return GCReport{}, fmt.Errorf("scroll points: %w", err)
	}

	rep := GCReport{DryRun: opts.DryRun, Scanned: len(all)}
	deleteSet := make(map[string]bool)
	clusters := make(map[string][]memory.Antibody)

	for _, ab := range all {
		if strings.ToLower(strings.TrimSpace(ab.Source)) == memory.SourceCurated {
			rep.SkippedCurated++
			continue
		}
		if ab.ID == "" {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(ab.Status))
		outcome := strings.ToLower(strings.TrimSpace(ab.Outcome))
		ref := ab.Timestamp
		if ab.LastSeen != nil && !ab.LastSeen.IsZero() {
			ref = *ab.LastSeen
		}
		age := time.Duration(0)
		if !ref.IsZero() {
			age = opts.Now.Sub(ref)
		}

		switch {
		case status == "provisional" && !ref.IsZero() && age > opts.ProvisionalTTL:
			deleteSet[ab.ID] = true
			rep.ExpiredProv++
			continue
		case (outcome == "failed_attempt" || status == "relapsed") && !ref.IsZero() && age > opts.FailedTTL:
			deleteSet[ab.ID] = true
			rep.ExpiredFailed++
			continue
		case !ref.IsZero() && age > opts.EpisodicTTL:
			deleteSet[ab.ID] = true
			rep.ExpiredEpisodic++
			continue
		}

		key := strings.Join([]string{
			strings.ToLower(strings.TrimSpace(ab.Host)),
			strings.ToLower(strings.TrimSpace(ab.Unit)),
			memory.NormalizedErrorSig(ab.ErrorSig),
			outcome,
			status,
		}, "\x00")
		clusters[key] = append(clusters[key], ab)
	}

	type keepUpdate struct {
		id       string
		seen     int
		lastSeen time.Time
	}
	var updates []keepUpdate
	for _, group := range clusters {
		if len(group) < 2 {
			continue
		}
		sort.SliceStable(group, func(i, j int) bool {
			return group[i].Timestamp.After(group[j].Timestamp)
		})
		keeper := group[0]
		totalSeen := max(1, keeper.SeenCount)
		latest := keeper.Timestamp
		if keeper.LastSeen != nil && keeper.LastSeen.After(latest) {
			latest = *keeper.LastSeen
		}
		for _, dup := range group[1:] {
			totalSeen += max(1, dup.SeenCount)
			if dup.Timestamp.After(latest) {
				latest = dup.Timestamp
			}
			if dup.LastSeen != nil && dup.LastSeen.After(latest) {
				latest = *dup.LastSeen
			}
			if !deleteSet[dup.ID] {
				deleteSet[dup.ID] = true
				rep.Deduped++
			}
		}
		if latest.IsZero() {
			latest = opts.Now
		}
		updates = append(updates, keepUpdate{id: keeper.ID, seen: totalSeen, lastSeen: latest.UTC()})
	}

	for id := range deleteSet {
		rep.DeletedIDs = append(rep.DeletedIDs, id)
	}
	sort.Strings(rep.DeletedIDs)
	rep.UpdatedKeepCount = len(updates)

	if opts.DryRun {
		return rep, nil
	}
	for _, u := range updates {
		if err := mc.UpdatePayload(ctx, u.id, map[string]any{
			"seen_count": u.seen,
			"last_seen":  u.lastSeen,
		}); err != nil {
			return rep, fmt.Errorf("update keeper %s: %w", u.id, err)
		}
	}
	if len(rep.DeletedIDs) > 0 {
		if err := mc.Delete(ctx, rep.DeletedIDs); err != nil {
			return rep, fmt.Errorf("delete expired/duplicate points: %w", err)
		}
	}
	return rep, nil
}
