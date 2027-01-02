package kb

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/BluestemIS/rhizod/internal/memory"
)

// AuditEntry summarizes citation outcomes for a single curated or verified antibody.
type AuditEntry struct {
	ID            string  `json:"id"`
	Source        string  `json:"source,omitempty"`
	KBPath        string  `json:"kb_path,omitempty"`
	Title         string  `json:"title,omitempty"`
	Unit          string  `json:"unit,omitempty"`
	Status        string  `json:"status,omitempty"`
	CitedTotal    int     `json:"cited_total"`
	CitedVerified int     `json:"cited_verified"`
	CitedRelapsed int     `json:"cited_relapsed"`
	CitedFailed   int     `json:"cited_failed"`
	RelapseRate   float64 `json:"relapse_rate"`
	Suspect       bool    `json:"suspect"`
}

// AuditReport summarizes citation attribution across all stored antibodies.
type AuditReport struct {
	Scanned int          `json:"scanned"`
	Entries []AuditEntry `json:"entries"`
	Suspect []AuditEntry `json:"suspect,omitempty"`
}

// Audit scans Qdrant for recalled_ids citations and flags curated/verified entries
// whose cited incidents repeatedly fail or relapse.
func Audit(ctx context.Context, mc *memory.Client) (AuditReport, error) {
	if mc == nil {
		return AuditReport{}, fmt.Errorf("memory client is not configured")
	}
	all, err := mc.ScrollAll(ctx, nil, 200)
	if err != nil {
		return AuditReport{}, fmt.Errorf("scroll points: %w", err)
	}

	byID := make(map[string]*AuditEntry)
	for _, ab := range all {
		if ab.ID == "" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(ab.Source)) == memory.SourceCurated || strings.ToLower(strings.TrimSpace(ab.Status)) == "verified" {
			byID[ab.ID] = &AuditEntry{
				ID:     ab.ID,
				Source: ab.Source,
				KBPath: ab.KBPath,
				Title:  ab.Title,
				Unit:   ab.Unit,
				Status: ab.Status,
			}
		}
	}

	for _, ab := range all {
		if len(ab.RecalledIDs) == 0 {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(ab.Status))
		outcome := strings.ToLower(strings.TrimSpace(ab.Outcome))
		seen := make(map[string]bool, len(ab.RecalledIDs))
		for _, rid := range ab.RecalledIDs {
			rid = strings.TrimSpace(rid)
			if rid == "" || seen[rid] {
				continue
			}
			seen[rid] = true
			e := byID[rid]
			if e == nil {
				e = &AuditEntry{ID: rid}
				byID[rid] = e
			}
			e.CitedTotal++
			switch {
			case status == "relapsed":
				e.CitedRelapsed++
			case outcome == "failed_attempt":
				e.CitedFailed++
			case status == "verified":
				e.CitedVerified++
			}
		}
	}

	rep := AuditReport{Scanned: len(all)}
	for _, e := range byID {
		if e.CitedTotal == 0 {
			continue
		}
		bad := e.CitedRelapsed + e.CitedFailed
		e.RelapseRate = float64(bad) / float64(e.CitedTotal)
		if bad >= 2 || (e.CitedTotal >= 2 && e.RelapseRate > 0.30) {
			e.Suspect = true
			rep.Suspect = append(rep.Suspect, *e)
		}
		rep.Entries = append(rep.Entries, *e)
	}
	sortEntries := func(s []AuditEntry) {
		slices.SortFunc(s, func(a, b AuditEntry) int {
			if a.Suspect != b.Suspect {
				if a.Suspect {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.CitedRelapsed+b.CitedFailed, a.CitedRelapsed+a.CitedFailed); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
	}
	sortEntries(rep.Entries)
	sortEntries(rep.Suspect)
	return rep, nil
}
