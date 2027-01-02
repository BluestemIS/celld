package kb

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// Candidate represents a verified, zero-relapse episodic antibody pattern not yet promoted to Git KB.
type Candidate struct {
	AntibodyID string `json:"antibody_id"`
	Unit       string `json:"unit"`
	ErrorSig   string `json:"error_sig"`
	Verified   int    `json:"verified"`
	Hosts      int    `json:"hosts"`
	SampleFix  string `json:"sample_fix,omitempty"`
}

// Candidates scans Qdrant for verified episodic antibodies that have zero relapses/failures
// and are not already represented by source_antibody in dir.
func Candidates(ctx context.Context, mc *memory.Client, dir string, scrubber *redact.Scrubber, minVerified int) ([]Candidate, error) {
	if mc == nil {
		return nil, fmt.Errorf("memory client is not configured")
	}
	if minVerified <= 0 {
		minVerified = 2
	}
	promoted := make(map[string]bool)
	if dir != "" {
		entries, _, err := LoadDir(dir, scrubber)
		if err == nil {
			for _, e := range entries {
				if e.SourceAntibody != "" {
					promoted[strings.TrimSpace(e.SourceAntibody)] = true
				}
			}
		}
	}

	all, err := mc.ScrollAll(ctx, nil, 200)
	if err != nil {
		return nil, fmt.Errorf("scroll points: %w", err)
	}

	type agg struct {
		abID     string
		unit     string
		sig      string
		verified int
		bad      int
		hosts    map[string]bool
		fix      string
		promoted bool
	}
	groups := make(map[string]*agg)
	for _, ab := range all {
		if strings.ToLower(strings.TrimSpace(ab.Source)) == memory.SourceCurated {
			continue
		}
		disp, _ := memory.Classify(ab, "")
		if disp == memory.DispositionQuarantined || ab.Unit == "" {
			continue
		}
		sig := memory.NormalizedErrorSig(ab.ErrorSig)
		key := ab.Unit + "\x00" + sig
		g := groups[key]
		if g == nil {
			g = &agg{unit: ab.Unit, sig: sig, hosts: make(map[string]bool)}
			groups[key] = g
		}
		if promoted[ab.ID] {
			g.promoted = true
		}
		if ab.Host != "" {
			g.hosts[ab.Host] = true
		}
		switch {
		case disp == memory.DispositionAntiMemory:
			g.bad++
		case strings.ToLower(strings.TrimSpace(ab.Status)) == "verified" && strings.ToLower(strings.TrimSpace(ab.Outcome)) == "cured":
			g.verified++
			if g.abID == "" {
				g.abID = ab.ID
			}
			if g.fix == "" {
				g.fix = ab.FixSummary
			}
		}
	}

	var out []Candidate
	for _, g := range groups {
		if g.promoted || g.bad > 0 || g.verified < minVerified {
			continue
		}
		out = append(out, Candidate{
			AntibodyID: g.abID,
			Unit:       g.unit,
			ErrorSig:   g.sig,
			Verified:   g.verified,
			Hosts:      len(g.hosts),
			SampleFix:  g.fix,
		})
	}
	slices.SortFunc(out, func(a, b Candidate) int {
		if c := cmp.Compare(b.Verified, a.Verified); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Unit, b.Unit); c != 0 {
			return c
		}
		return cmp.Compare(a.ErrorSig, b.ErrorSig)
	})
	return out, nil
}
