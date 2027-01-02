package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/BluestemIS/rhizod/internal/memory"
)

// PromotionDraft is a reviewable, observe-only T1 rule proposal generated from a
// verified MaturationCandidate. It never enables enforcement automatically.
type PromotionDraft struct {
	Unit        string `json:"unit"`
	Signature   string `json:"signature"`
	Verified    int    `json:"verified"`
	SampleHosts int    `json:"sample_hosts"`
	SampleFix   string `json:"sample_fix,omitempty"`
	RuleYAML    string `json:"rule_yaml"`
}

// DraftPromotion renders a conservative observe-only T1 rule draft in YAML for
// submission through the normal GitOps proposal and peer-review flow.
func DraftPromotion(c MaturationCandidate) PromotionDraft {
	var b strings.Builder
	fmt.Fprintf(&b, "# T1 promotion candidate: %d verified cures, 0 relapses across %d host(s)\n", c.Verified, max(1, c.SampleHosts))
	if c.SampleFix != "" {
		cleanFix := strings.ReplaceAll(strings.TrimSpace(c.SampleFix), "\n", " ")
		fmt.Fprintf(&b, "# Sample verified fix: %s\n", cleanFix)
	}
	b.WriteString("- unit: " + yamlQuote(c.Unit) + "\n")
	b.WriteString("  observe: true\n")
	if c.Signature != "" {
		b.WriteString("  match_error: " + yamlQuote(c.Signature) + "\n")
	}
	b.WriteString("  action: restart_unit\n")
	b.WriteString("  max_per_hour: 2\n")
	b.WriteString("  cooldown_sec: 300\n")
	return PromotionDraft{
		Unit:        c.Unit,
		Signature:   c.Signature,
		Verified:    c.Verified,
		SampleHosts: c.SampleHosts,
		SampleFix:   c.SampleFix,
		RuleYAML:    b.String(),
	}
}

// DraftPromotions builds PromotionDrafts for a slice of MaturationCandidates.
func DraftPromotions(cands []MaturationCandidate) []PromotionDraft {
	if len(cands) == 0 {
		return nil
	}
	out := make([]PromotionDraft, len(cands))
	for i, c := range cands {
		out[i] = DraftPromotion(c)
	}
	return out
}

func yamlQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return "\"" + s + "\""
}

// MaturationCandidate identifies a repeatedly verified, zero-relapse antibody pattern
// eligible to graduate from expensive T2 LLM investigation into a deterministic T1 rule.
type MaturationCandidate struct {
	Unit        string `json:"unit"`
	Signature   string `json:"signature"`
	Verified    int    `json:"verified"`
	SampleFix   string `json:"sample_fix,omitempty"`
	SampleHosts int    `json:"sample_hosts"`
}

// FindMaturationCandidates scans episodic antibodies and returns patterns with at least
// minVerified durable cures and zero relapses/failures.
func FindMaturationCandidates(antibodies []memory.Antibody, minVerified int) []MaturationCandidate {
	if minVerified <= 0 {
		minVerified = 3
	}
	type agg struct {
		unit     string
		sig      string
		verified int
		bad      int
		fix      string
		hosts    map[string]bool
	}
	groups := make(map[string]*agg)
	for _, ab := range antibodies {
		if ab.Unit == "" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(ab.Source)) == memory.SourceCurated {
			continue
		}
		disp, _ := memory.Classify(ab, "")
		if disp == memory.DispositionQuarantined {
			continue
		}
		sig := memory.NormalizedErrorSig(ab.ErrorSig)
		key := ab.Unit + "\x00" + sig
		g := groups[key]
		if g == nil {
			g = &agg{unit: ab.Unit, sig: sig, hosts: make(map[string]bool)}
			groups[key] = g
		}
		if ab.Host != "" {
			g.hosts[ab.Host] = true
		}
		switch {
		case disp == memory.DispositionAntiMemory:
			g.bad++
		case ab.Outcome == "cured" && ab.Status == "verified":
			g.verified++
			if g.fix == "" && ab.FixSummary != "" {
				g.fix = ab.FixSummary
			}
		}
	}

	var out []MaturationCandidate
	for _, g := range groups {
		if g.verified >= minVerified && g.bad == 0 {
			out = append(out, MaturationCandidate{
				Unit:        g.unit,
				Signature:   g.sig,
				Verified:    g.verified,
				SampleFix:   g.fix,
				SampleHosts: len(g.hosts),
			})
		}
	}
	slices.SortFunc(out, func(a, b MaturationCandidate) int {
		if c := cmp.Compare(b.Verified, a.Verified); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Unit, b.Unit); c != 0 {
			return c
		}
		return cmp.Compare(a.Signature, b.Signature)
	})
	return out
}
