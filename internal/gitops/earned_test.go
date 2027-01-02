package gitops

import "testing"

func TestEarnedTrackerFailClosedAndStreakReset(t *testing.T) {
	repo := t.TempDir()

	// Disabled by default -> always refuses.
	disabled := NewEarnedTracker(EarnedPolicy{AllowedClasses: []string{"hosts/*/logrotate.conf"}}, repo)
	if ok, _ := disabled.CanAutoApply([]string{"hosts/dev/logrotate.conf"}); ok {
		t.Fatal("disabled tracker must refuse auto-apply")
	}

	tr := NewEarnedTracker(EarnedPolicy{
		Enabled:          true,
		MinConsecutiveOK: 3,
		AllowedClasses:   []string{"hosts/*/logrotate.conf"},
	}, repo)

	files := []string{"hosts/dev/logrotate.conf"}
	tr.RecordOutcome(files, true)
	tr.RecordOutcome(files, true)
	if ok, _ := tr.CanAutoApply(files); ok {
		t.Fatal("expected refusal before MinConsecutiveOK")
	}

	tr.RecordOutcome(files, true)
	if ok, why := tr.CanAutoApply(files); !ok {
		t.Fatalf("expected auto-apply allowed after 3 consecutive OKs, got: %s", why)
	}

	// Unlisted class must still be refused.
	if ok, _ := tr.CanAutoApply([]string{"hosts/dev/nginx.conf"}); ok {
		t.Fatal("unlisted file class must be refused")
	}

	// Guarded T3 path must always be refused even if matched.
	if ok, _ := tr.CanAutoApply([]string{"configs/services/opsd/files/opsd.py"}); ok {
		t.Fatal("guarded T3 path must always be refused")
	}

	// Failure resets streak to 0.
	tr.RecordOutcome(files, false)
	if tr.Streak("hosts/*/logrotate.conf") != 0 {
		t.Fatal("expected streak reset to 0 on failure")
	}
	if ok, _ := tr.CanAutoApply(files); ok {
		t.Fatal("expected refusal after streak reset")
	}
}
