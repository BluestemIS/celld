package memory

import (
	"slices"
	"strings"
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
	maxBoost              = boostCuratedVerified
	maxAntiMemoryWarnings = 2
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

func applyBoost(rawScore float64, ab Antibody) float64 {
	s := rawScore + rankBoost(ab)
	if s > 1.0 {
		return 1.0
	}
	return s
}
