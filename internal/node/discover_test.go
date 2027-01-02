package node

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/discover"
	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

type stubDiscoverScanner struct {
	raw discover.RawScan
}

func (s *stubDiscoverScanner) Scan(context.Context) (discover.RawScan, error) {
	return s.raw, nil
}

func TestNodePassiveDiscoveryHeartbeatMetricsAndInferredInhibition(t *testing.T) {
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Observe)
	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "rhizod.prom")
	statePath := filepath.Join(dir, "discovery.json")

	c.cfg.MetricsFile = metricsPath
	c.metrics = probe.NewMetrics(metricsPath)
	c.cfg.Discover = discover.Config{
		Enabled:                  true,
		IntervalSec:              300,
		StateFile:                statePath,
		PromoteAfterObservations: 1,
		UseInferredInhibition:    false, // default observe-only
	}
	c.cfg.Units = []UnitConfig{
		{Name: "app.service", Provides: []string{"web-api"}},
	}

	// Seed a peer heartbeat advertising db1 @ 192.168.1.20:5432 providing "postgres".
	if err := c.nc.PublishHeartbeat(protocol.Heartbeat{
		Host:    "db1",
		Healthy: true,
		Discovery: &protocol.Discovery{
			Addresses: []string{"192.168.1.20"},
			Listeners: []protocol.Listener{
				{Unit: "postgresql.service", Proto: "tcp", Port: 5432, Provides: []string{"postgres"}},
			},
		},
	}); err != nil {
		t.Fatalf("publish peer heartbeat: %v", err)
	}

	c.SetDiscoveryScanner(&stubDiscoverScanner{raw: discover.RawScan{
		Addresses: []string{"192.168.1.10"},
		Units:     []string{"app.service", "caddy.service"},
		Listeners: []discover.RawListener{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 8080, Unit: "app.service", Process: "app"},
			{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Unit: "caddy.service", Process: "caddy"},
		},
		Outbound: []discover.RawOutbound{
			{LocalUnit: "app.service", RemoteIP: "192.168.1.20", RemotePort: 5432},
		},
	}})

	c.Tick(context.Background())

	// 1. State persisted on disk.
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected discovery state file %s: %v", statePath, err)
	}

	// 2. Heartbeat includes compact Discovery summary with resolved inferred dep.
	hbs, err := c.nc.ListHeartbeats()
	if err != nil {
		t.Fatal(err)
	}
	var selfHB *protocol.Heartbeat
	for i := range hbs {
		if hbs[i].Host == c.cfg.Host {
			selfHB = &hbs[i]
			break
		}
	}
	if selfHB == nil || selfHB.Discovery == nil {
		t.Fatalf("expected self heartbeat with Discovery summary, got %+v", selfHB)
	}
	if !slices.Contains(selfHB.Discovery.InferredDeps, "postgres") {
		t.Fatalf("expected inferred dep 'postgres' in heartbeat, got %+v", selfHB.Discovery)
	}

	// 3. Observe-only default: effectiveDepends does NOT include inferred upstreams yet.
	if deps := c.effectiveDepends(c.cfg.Units[0]); slices.Contains(deps, "postgres") {
		t.Fatalf("expected observe-only discovery not to inject inferred deps, got %v", deps)
	}

	// 4. Opt-in UseInferredInhibition: effectiveDepends includes "postgres" (and never self-provides "web-api").
	c.cfg.Discover.UseInferredInhibition = true
	deps := c.effectiveDepends(c.cfg.Units[0])
	if !slices.Contains(deps, "postgres") {
		t.Fatalf("expected opt-in inferred dep 'postgres', got %v", deps)
	}
	if slices.Contains(deps, "web-api") {
		t.Fatalf("unit must never inhibit itself on its own provides: %v", deps)
	}

	// 5. Flushed Prometheus textfile on disk includes discovery gauges.
	rawMetrics, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatalf("read metrics file %s: %v", metricsPath, err)
	}
	m := string(rawMetrics)
	if !strings.Contains(m, `rhizod_discovered_services{role="serve",managed="false"} 1`) ||
		!strings.Contains(m, `rhizod_discovered_edges{role="serve",stable="true",resolved="true"} 1`) {
		t.Fatalf("unexpected discovery metrics:\n%s", m)
	}
}
