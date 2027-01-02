package node

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/runway"
)

type stubRunwayCollector struct {
	snap runway.Snapshot
}

func (s *stubRunwayCollector) Collect(context.Context, []string, []string, []string) (runway.Snapshot, error) {
	return s.snap, nil
}

func TestNodeRunwaySamplingAndMetrics(t *testing.T) {
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Observe)
	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "rhizod.prom")
	statePath := filepath.Join(dir, "runway.json")

	c.cfg.MetricsFile = metricsPath
	c.metrics = probe.NewMetrics(metricsPath)
	c.cfg.Runway = runway.Config{
		Enabled:     true,
		StateFile:   statePath,
		IntervalSec: 300,
		DiskPaths:   []string{"/"},
	}
	c.SetRunwayCollector(&stubRunwayCollector{snap: runway.Snapshot{
		Disks: []runway.DiskSample{{Path: "/", BytesUsed: 50, BytesTotal: 100, InodesUsed: 10, InodesTotal: 1000}},
		Certs: []runway.CertStatus{{
			Endpoint:  "127.0.0.1:443",
			NotAfter:  time.Now().UTC().Add(30 * 24 * time.Hour),
			DaysLeft:  30,
			CheckedAt: time.Now().UTC(),
		}},
		Load1:   0.25,
		HasLoad: true,
	}})

	c.Tick(context.Background())

	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected runway state file %s: %v", statePath, err)
	}
	rawMetrics, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	m := string(rawMetrics)
	if !strings.Contains(m, `rhizod_runway_last_scan_timestamp_seconds{role="serve"}`) ||
		!strings.Contains(m, `rhizod_runway_tls_cert_days_left{role="serve",endpoint="127.0.0.1:443"} 30.00`) ||
		!strings.Contains(m, `rhizod_runway_warning{role="serve",kind="disk_bytes",target="/"} 0`) {
		t.Fatalf("unexpected runway metrics:\n%s", m)
	}
}
