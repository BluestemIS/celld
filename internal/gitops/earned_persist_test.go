package gitops

import (
	"path/filepath"
	"testing"
)

func TestEarnedTrackerPersistenceAndExclusions(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "earned_streaks.json")
	policy := EarnedPolicy{
		Enabled:          true,
		MinConsecutiveOK: 2,
		AllowedClasses:   []string{"hosts/app/*.conf", "hosts/edge/**", "kb/**"},
	}

	et := NewEarnedTracker(policy, dir)
	if err := et.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}

	et.RecordOutcomeWithReason([]string{"hosts/app/demo.conf"}, true, "")
	et.RecordOutcomeWithReason([]string{"hosts/app/demo.conf"}, true, "")

	// Reload in a fresh tracker simulating Steward restart.
	reloaded := NewEarnedTracker(policy, dir)
	if err := reloaded.SetStateFile(stateFile); err != nil {
		t.Fatalf("reload SetStateFile: %v", err)
	}
	if got := reloaded.Streak("hosts/app/*.conf"); got != 2 {
		t.Fatalf("expected persisted streak=2, got %d", got)
	}
	if ok, why := reloaded.CanAutoApply([]string{"hosts/app/demo.conf"}); !ok {
		t.Fatalf("expected allowed class with streak=2 to qualify, got denied: %s", why)
	}

	// Permanent exclusions override even explicit allowlist entries.
	for _, p := range []string{"hosts/edge/gw.conf", "kb/db.service/fix.md"} {
		reloaded.RecordOutcome([]string{p}, true)
		reloaded.RecordOutcome([]string{p}, true)
		if ok, _ := reloaded.CanAutoApply([]string{p}); ok {
			t.Fatalf("permanently excluded path %s must never auto-apply", p)
		}
	}

	// Instant reset on rollback/relapse persists reason.
	reloaded.RecordOutcomeWithReason([]string{"hosts/app/demo.conf"}, false, "antibody_relapsed")
	reloaded2 := NewEarnedTracker(policy, dir)
	if err := reloaded2.SetStateFile(stateFile); err != nil {
		t.Fatal(err)
	}
	if got := reloaded2.Streak("hosts/app/*.conf"); got != 0 {
		t.Fatalf("expected reset streak=0, got %d", got)
	}
	if got := reloaded2.LastResetReason(); got != "antibody_relapsed" {
		t.Fatalf("expected reset reason antibody_relapsed, got %q", got)
	}
}
