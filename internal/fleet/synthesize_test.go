package fleet

import (
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestSynthesizeScopes(t *testing.T) {
	now := time.Now().UTC()

	// 1. Healthy fleet.
	healthy := []protocol.Heartbeat{
		{Host: "a", Hypervisor: "hv1", Healthy: true, Timestamp: now},
		{Host: "b", Hypervisor: "hv1", Healthy: true, Timestamp: now},
	}
	if rep := Synthesize(healthy, now, 3); rep.Scope != "healthy" {
		t.Fatalf("expected healthy, got %+v", rep)
	}

	// 2. Hypervisor-wide outage.
	hvDown := []protocol.Heartbeat{
		{Host: "g1", Hypervisor: "hv1", Healthy: false, Timestamp: now},
		{Host: "g2", Hypervisor: "hv1", Healthy: false, Timestamp: now},
		{Host: "g3", Hypervisor: "hv1", Healthy: false, Timestamp: now},
	}
	if rep := Synthesize(hvDown, now, 3); rep.Scope != "hypervisor_wide" || len(rep.Correlated) != 1 {
		t.Fatalf("expected hypervisor_wide, got %+v", rep)
	}

	// 3. Package regression.
	reg := []protocol.Heartbeat{
		{Host: "n1", Hypervisor: "hv1", Healthy: true, Timestamp: now, Machine: &protocol.Machine{Bad: &protocol.Target{Packages: []string{"openssl 3.0.1"}}}},
	}
	if rep := Synthesize(reg, now, 3); rep.Scope != "package_regression" || len(rep.Regressions) != 1 {
		t.Fatalf("expected package_regression, got %+v", rep)
	}

	// 4. Isolated host.
	iso := []protocol.Heartbeat{
		{Host: "n1", Hypervisor: "hv1", Healthy: false, Timestamp: now},
		{Host: "n2", Hypervisor: "hv1", Healthy: true, Timestamp: now},
	}
	if rep := Synthesize(iso, now, 3); rep.Scope != "isolated_host" || len(rep.UnhealthyHosts) != 1 {
		t.Fatalf("expected isolated_host, got %+v", rep)
	}
}
