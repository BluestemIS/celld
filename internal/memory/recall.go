package memory

import (
	"slices"
	"strings"
	"time"
)

// Disposition describes how a recalled Antibody may be used.
type Disposition int

const (
	// DispositionQuarantined means the record must never be surfaced anywhere (not even as anti-memory).
	DispositionQuarantined Disposition = iota
	// DispositionAntiMemory means the record represents a failed or relapsed attempt (warning section only).
	DispositionAntiMemory
	// DispositionRemedy means the record is an admitted candidate cure (curated, verified, provisional, or legacy).
	DispositionRemedy
)

// RecallResult partitions recalled hits into recommended remedies and anti-memory warnings.
type RecallResult struct {
	Remedies []Hit `json:"remedies"`
	Warnings []Hit `json:"warnings,omitempty"`
}

const (
	boostCuratedVerified  = 0.10
	boostEpisodicVerified = 0.04
	boostUnitMatch        = 0.06
	maxBoost              = boostCuratedVerified + boostUnitMatch
	maxAntiMemoryWarnings = 2

	episodicDecayGrace  = 60 * 24 * time.Hour
	episodicDecayStep   = 30 * 24 * time.Hour
	episodicDecayAmount = 0.01
	episodicDecayCap    = 0.06
)

// Classify assigns a 3-way recall disposition to an Antibody for the given target host.
// Legacy records (SchemaVersion == 0, Status == "") remain compatible.
func Classify(ab Antibody, host string) (Disposition, string) {
	status := strings.ToLower(strings.TrimSpace(ab.Status))
	outcome := strings.ToLower(strings.TrimSpace(ab.Outcome))

	switch {
	case ab.Revoked:
		return DispositionQuarantined, "revoked"
	case status == "revoked":
		return DispositionQuarantined, "revoked"
	case status == "deprecated":
		return DispositionQuarantined, "status_deprecated"
	case status == "draft":
		return DispositionQuarantined, "status_draft"
	case ab.SchemaVersion < 0 || ab.SchemaVersion > CurrentSchemaVersion:
		return DispositionQuarantined, "incompatible_schema"
	case len(ab.Hosts) > 0 && host != "" && !slices.Contains(ab.Hosts, host):
		return DispositionQuarantined, "host_scope_mismatch"
	case outcome != "cured" && outcome != "failed_attempt":
		return DispositionQuarantined, "invalid_outcome"
	case status == "relapsed":
		return DispositionAntiMemory, "relapsed"
	case outcome == "failed_attempt":
		return DispositionAntiMemory, "failed_attempt"
	default:
		return DispositionRemedy, ""
	}
}

// AdmitVerified reports whether an Antibody is safe to surface in strict verified-only contexts (e.g. Ambassador alerts).
func AdmitVerified(ab Antibody, host string) (bool, string) {
	disp, reason := Classify(ab, host)
	if disp != DispositionRemedy {
		if reason == "" {
			reason = "not_remedy"
		}
		return false, reason
	}
	if strings.ToLower(strings.TrimSpace(ab.Status)) != "verified" {
		return false, "unverified_or_provisional"
	}
	return true, ""
}

func rankBoost(ab Antibody) float64 {
	status := strings.ToLower(strings.TrimSpace(ab.Status))
	if status != "verified" {
		return 0
	}
	if strings.ToLower(strings.TrimSpace(ab.Source)) == SourceCurated {
		return boostCuratedVerified
	}
	return boostEpisodicVerified
}

func unitMatches(ab Antibody, targetUnit string) bool {
	u := strings.ToLower(strings.TrimSpace(targetUnit))
	if u == "" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(ab.Unit)) == u {
		return true
	}
	for _, au := range ab.Units {
		if strings.ToLower(strings.TrimSpace(au)) == u {
			return true
		}
	}
	return false
}

func recencyDecay(ab Antibody, now time.Time) float64 {
	if strings.ToLower(strings.TrimSpace(ab.Source)) == SourceCurated {
		return 0
	}
	ref := ab.Timestamp
	if ab.LastSeen != nil && !ab.LastSeen.IsZero() {
		ref = *ab.LastSeen
	}
	if ref.IsZero() || now.IsZero() {
		return 0
	}
	age := now.Sub(ref)
	if age <= episodicDecayGrace {
		return 0
	}
	steps := int((age - episodicDecayGrace) / episodicDecayStep)
	if steps <= 0 {
		return 0
	}
	d := float64(steps) * episodicDecayAmount
	if d > episodicDecayCap {
		return episodicDecayCap
	}
	return d
}

// NormalizedErrorSig normalizes whitespace and casing for dedup/grouping keys.
func NormalizedErrorSig(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func applyBoost(rawScore float64, ab Antibody) float64 {
	return applyBoostForTarget(rawScore, ab, "", time.Time{})
}

func applyBoostForTarget(rawScore float64, ab Antibody, targetUnit string, now time.Time) float64 {
	s := rawScore + rankBoost(ab)
	if unitMatches(ab, targetUnit) {
		s += boostUnitMatch
	}
	s -= recencyDecay(ab, now)
	if s > 1.0 {
		return 1.0
	}
	if s < 0 {
		return 0
	}
	return s
}
