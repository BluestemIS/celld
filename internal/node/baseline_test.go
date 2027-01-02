package node

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/baseline"
	"github.com/BluestemIS/rhizod/internal/probe"
)

func TestNodeBaselineTransientRecoveryAndMetrics(t *testing.T) {
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Observe)
	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "rhizod.prom")
	statePath := filepath.Join(dir, "baselines.json")

	c.cfg.MetricsFile = metricsPath
	c.metrics = probe.NewMetrics(metricsPath)
	c.cfg.Baseline = baseline.Config{
		Enabled:          true,
		StateFile:        statePath,
		Adapt:            true,
		MinSamples:       2,
		MinProbeFailures: 1,
		MaxProbeFailures: 4,
	}
	c.baseline = newBaselineKeeper(c.cfg)
	c.cfg.Units = []UnitConfig{
		{Name: "api.service", ProbeURL: "http://127.0.0.1:8080/health", ProbeFailures: 2},
	}

	// 1. Healthy probe records latency.
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		time.Sleep(2 * time.Millisecond)
		return 200, nil
	}
	c.Tick(context.Background())

	// 2. Single transient failure followed by recovery -> TransientRecoveries = 1.
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		return 503, errors.New("http 503")
	}
	c.Tick(context.Background())
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		return 200, nil
	}
	c.Tick(context.Background())

	// 3. Second transient failure followed by recovery -> TransientRecoveries = 2 -> adaptive probe_failures bumps 2 -> 3.
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		return 503, errors.New("http 503")
	}
	c.Tick(context.Background())
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		return 200, nil
	}
	c.Tick(context.Background())

	st := c.baseline.State()
	u := st.Units["api.service"]
	if u == nil {
		t.Fatalf("expected api.service baseline profile, got %+v", st.Units)
	}
	if u.ProbeLatencyMs.Count < 3 {
		t.Fatalf("expected >= 3 healthy probe latency samples, got %d", u.ProbeLatencyMs.Count)
	}
	if u.TransientRecoveries != 2 {
		t.Fatalf("expected 2 transient recoveries, got %d", u.TransientRecoveries)
	}
	if pf, diff := c.baseline.EffectiveProbeFailures("api.service", 2); pf != 3 || !diff {
		t.Fatalf("expected adapted probe_failures=3, got %d diff=%v", pf, diff)
	}

	rawMetrics, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	m := string(rawMetrics)
	if !strings.Contains(m, `rhizod_baseline_adapt_active{role="serve"} 1`) ||
		!strings.Contains(m, `rhizod_baseline_reflex_outcomes_total{role="serve",unit="api.service",outcome="transient"} 2`) ||
		!strings.Contains(m, `rhizod_baseline_probe_latency_ewma_ms{role="serve",unit="api.service"}`) {
		t.Fatalf("unexpected metrics:\n%s", m)
	}
}
