package fleet

import (
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestDetectCorrelatedAnomaly(t *testing.T) {
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	peers := []protocol.Heartbeat{
		{Host: "hv2", Hypervisor: "hv2", Healthy: false, Timestamp: now}, // hypervisor itself ignored
		{Host: "guest-a", Hypervisor: "hv2", Healthy: false, Timestamp: now},
		{Host: "guest-b", Hypervisor: "hv2", Healthy: false, Timestamp: now},
		{Host: "guest-c", Hypervisor: "hv2", Healthy: true, Timestamp: now},
		{Host: "guest-old", Hypervisor: "hv2", Healthy: false, Timestamp: now.Add(-10 * time.Minute)},
		{Host: "other-hv", Hypervisor: "hv1", Healthy: false, Timestamp: now},
	}

	rep, ok := DetectCorrelatedAnomaly("self", "hv2", peers, now, 3)
	if !ok {
		t.Fatalf("expected correlated anomaly (self + guest-a + guest-b = 3)")
	}
	if rep.Hypervisor != "hv2" || len(rep.Affected) != 3 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Below threshold -> false.
	if _, ok := DetectCorrelatedAnomaly("self", "hv2", peers, now, 4); ok {
		t.Fatalf("expected no correlated anomaly with minUnhealthy=4")
	}
}

func TestAssignWatchdogsDeterministicAndBalanced(t *testing.T) {
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	hosts := []string{"a", "b", "c", "d", "e"}
	peers := make([]protocol.Heartbeat, 0, len(hosts))
	for _, h := range hosts {
		peers = append(peers, protocol.Heartbeat{
			Host:      h,
			Timestamp: now,
			Healthy:   true,
			Discovery: &protocol.Discovery{Addresses: []string{"10.0.0.1"}},
		})
	}

	// Every target must be watched by exactly k=2 distinct observers.
	watchedBy := make(map[string]int)
	for _, obs := range hosts {
		assigned := AssignWatchdogs(obs, peers, now, 2)
		for _, a := range assigned {
			if a.TargetHost == obs {
				t.Fatalf("host %s assigned to watch itself", obs)
			}
			watchedBy[a.TargetHost]++
		}
	}
	for _, target := range hosts {
		if watchedBy[target] != 2 {
			t.Fatalf("target %s expected 2 observers, got %d", target, watchedBy[target])
		}
	}
}

func TestFindMaturationCandidates(t *testing.T) {
	abs := []memory.Antibody{
		// Good candidate: 3 verified cures, 0 relapses across 2 hosts.
		{Host: "dev", Unit: "app.service", ErrorSig: "timeout", Outcome: "cured", Status: "verified", FixSummary: "restart pool"},
		{Host: "dev", Unit: "app.service", ErrorSig: "Timeout", Outcome: "cured", Status: "verified", FixSummary: "restart pool"},
		{Host: "proxy", Unit: "app.service", ErrorSig: "timeout", Outcome: "cured", Status: "verified", FixSummary: "restart pool"},
		// Disqualified: 3 verified cures BUT 1 relapsed.
		{Host: "dev", Unit: "db.service", ErrorSig: "oom", Outcome: "cured", Status: "verified"},
		{Host: "dev", Unit: "db.service", ErrorSig: "oom", Outcome: "cured", Status: "verified"},
		{Host: "dev", Unit: "db.service", ErrorSig: "oom", Outcome: "cured", Status: "verified"},
		{Host: "dev", Unit: "db.service", ErrorSig: "oom", Outcome: "failed_attempt", Status: "relapsed"},
		// Too few verified.
		{Host: "dev", Unit: "web.service", ErrorSig: "502", Outcome: "cured", Status: "verified"},
	}

	cands := FindMaturationCandidates(abs, 3)
	if len(cands) != 1 {
		t.Fatalf("expected exactly 1 maturation candidate, got %+v", cands)
	}
	if cands[0].Unit != "app.service" || cands[0].Verified != 3 || cands[0].SampleHosts != 2 {
		t.Fatalf("unexpected candidate: %+v", cands[0])
	}

	drafts := DraftPromotions(cands)
	if len(drafts) != 1 {
		t.Fatalf("expected 1 promotion draft, got %d", len(drafts))
	}
	y := drafts[0].RuleYAML
	for _, want := range []string{`unit: "app.service"`, "observe: true", `match_error: "timeout"`, "action: restart_unit", "Sample verified fix: restart pool"} {
		if !contains(y, want) {
			t.Fatalf("draft YAML missing %q:\n%s", want, y)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}())
}
