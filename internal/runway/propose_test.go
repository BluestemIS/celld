package runway

import (
	"strings"
	"testing"
)

func TestDraftProactiveActions(t *testing.T) {
	forecasts := []Forecast{
		{Kind: "disk_bytes", Target: "/", RunwayHours: 18, R2: 0.94, Confident: true, Warning: true},
		{Kind: "unit_rss", Target: "app.service", RunwayHours: 48, R2: 0.88, Confident: true, Warning: true},
		// Ignored: not confident / not warning.
		{Kind: "unit_fds", Target: "noisy.service", RunwayHours: 10, R2: 0.2, Confident: false, Warning: false},
	}
	certs := []CertStatus{
		{Endpoint: "localhost:443", DaysLeft: 5},
		{Endpoint: "localhost:8443", DaysLeft: 60},
	}
	actions := DraftProactiveActions(forecasts, certs, []string{"flappy.service"}, 3)
	if len(actions) != 4 {
		t.Fatalf("expected 4 actions, got %+v", actions)
	}
	// Sorted critical first (disk 18h, cert 5d=120h), then warnings.
	if actions[0].Kind != "disk_exhaustion" || actions[0].Severity != "critical" || !actions[0].ObserveOnly {
		t.Fatalf("unexpected first action: %+v", actions[0])
	}
	if actions[1].Kind != "tls_expiry" || actions[1].Severity != "critical" {
		t.Fatalf("unexpected second action: %+v", actions[1])
	}
	y := FormatProactiveYAML(actions)
	for _, want := range []string{"proactive_actions:", `kind: "rss_leak"`, `action: "graceful_reload"`, "observe: true", `target: "flappy.service"`} {
		if !strings.Contains(y, want) {
			t.Fatalf("YAML missing %q:\n%s", want, y)
		}
	}
}
