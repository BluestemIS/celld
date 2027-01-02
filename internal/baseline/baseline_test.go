package baseline

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatWelfordAndEWMA(t *testing.T) {
	var s Stat
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	samples := []float64{10, 12, 14, 16, 18}
	for _, x := range samples {
		s.Observe(x, now)
	}
	if s.Count != 5 {
		t.Fatalf("expected count 5, got %d", s.Count)
	}
	if math.Abs(s.Mean-14.0) > 1e-9 {
		t.Fatalf("expected mean 14.0, got %v", s.Mean)
	}
	// Sample variance of {10,12,14,16,18} = 10, stddev = sqrt(10) ~ 3.16227766
	if math.Abs(s.StdDev()-math.Sqrt(10)) > 1e-9 {
		t.Fatalf("expected stddev sqrt(10), got %v", s.StdDev())
	}
	if s.Min != 10 || s.Max != 18 || s.Last != 18 {
		t.Fatalf("unexpected min/max/last: %v/%v/%v", s.Min, s.Max, s.Last)
	}
	if z := s.ZScore(14 + 2*math.Sqrt(10)); math.Abs(z-2.0) > 1e-9 {
		t.Fatalf("expected z-score 2.0, got %v", z)
	}
	// NaN and Inf must be ignored.
	s.Observe(math.NaN(), now)
	s.Observe(math.Inf(1), now)
	if s.Count != 5 {
		t.Fatalf("expected NaN/Inf to be ignored, got count %d", s.Count)
	}
}

func TestKeeperDurabilityRelapsesAndClampedAdaptations(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "baselines.json")
	cfg := Config{
		Enabled:              true,
		StateFile:            stateFile,
		Adapt:                false, // shadow mode first
		MinSamples:           3,
		MinStartLimitSec:     10,
		MaxStartLimitSec:     60,
		MinProbeFailures:     1,
		MaxProbeFailures:     3,
		RelapseWindowSec:     300,
		ShortCircuitRelapses: 2,
		MaxUnits:             2,
		MaxEvents:            5,
	}

	k := New(cfg, "app1")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// Record 3 successful restarts taking ~40s-50s warmup.
	k.RecordRestart("slow.service", 40*time.Second, true, t0)
	k.RecordHealthy("slow.service", t0.Add(6*time.Minute)) // durable cure!
	k.RecordRestart("slow.service", 45*time.Second, true, t0.Add(10*time.Minute))
	k.RecordHealthy("slow.service", t0.Add(16*time.Minute)) // durable cure!
	k.RecordRestart("slow.service", 50*time.Second, true, t0.Add(20*time.Minute))

	// Shadow mode: recommends adapted warmup (~56s, clamped <= 60s), but EffectiveStartLimit returns base 30s.
	rec := k.Recommend("slow.service", 30, 1)
	if !rec.Adapted || rec.StartLimitSec <= 45 || rec.StartLimitSec > 60 {
		t.Fatalf("unexpected warmup recommendation: %+v", rec)
	}
	if eff, diff := k.EffectiveStartLimit("slow.service", 30); eff != 30*time.Second || !diff {
		t.Fatalf("shadow mode must return base limit with diff=true, got %v diff=%v", eff, diff)
	}

	// Reload from disk with Adapt=true and verify persistence + active adaptation.
	cfg.Adapt = true
	k2 := New(cfg, "app1")
	if eff, diff := k2.EffectiveStartLimit("slow.service", 30); eff != time.Duration(rec.StartLimitSec)*time.Second || !diff {
		t.Fatalf("adapt mode should apply %ds, got %v diff=%v", rec.StartLimitSec, eff, diff)
	}

	// Transient recoveries bump probe_failures (clamped to MaxProbeFailures=3).
	k2.RecordTransientRecovery("slow.service", t0.Add(21*time.Minute))
	k2.RecordTransientRecovery("slow.service", t0.Add(22*time.Minute))
	if pf, diff := k2.EffectiveProbeFailures("slow.service", 1); pf != 2 || !diff {
		t.Fatalf("expected adapted probe_failures=2, got %d diff=%v", pf, diff)
	}

	// Consecutive relapses within RelapseWindowSec trigger T2 short-circuit recommendation.
	if rel := k2.RecordFailure("slow.service", t0.Add(22*time.Minute)); !rel {
		t.Fatal("expected failure within relapse window to count as relapse")
	}
	if sc, _ := k2.ShouldShortCircuitT2("slow.service"); sc {
		t.Fatal("expected 1 relapse not to short-circuit yet")
	}
	k2.RecordRestart("slow.service", 5*time.Second, true, t0.Add(23*time.Minute))
	if rel := k2.RecordFailure("slow.service", t0.Add(24*time.Minute)); !rel {
		t.Fatal("expected second relapse")
	}
	if sc, reason := k2.ShouldShortCircuitT2("slow.service"); !sc || !strings.Contains(reason, "short-circuit") {
		t.Fatalf("expected T2 short-circuit after 2 relapses, got %v %q", sc, reason)
	}

	// Verify ring buffer cap (MaxEvents=5) and metrics output.
	st := k2.State()
	if len(st.Units["slow.service"].Recent) > 5 {
		t.Fatalf("expected recent ring buffer <= 5, got %d", len(st.Units["slow.service"].Recent))
	}
	m := k2.Metrics("serve")
	if !strings.Contains(m, `rhizod_baseline_adapt_active{role="serve"} 1`) ||
		!strings.Contains(m, `rhizod_baseline_short_circuit_recommended{role="serve",unit="slow.service"} 1`) ||
		!strings.Contains(m, `rhizod_baseline_reflex_outcomes_total{role="serve",unit="slow.service",outcome="relapse"} 2`) ||
		!strings.Contains(m, `rhizod_baseline_reflex_outcomes_total{role="serve",unit="slow.service",outcome="cure"} 2`) {
		t.Fatalf("unexpected metrics:\n%s", m)
	}

	// Verify MaxUnits eviction drops oldest unit.
	k2.ObserveProbe("unit-b.service", 5*time.Millisecond, true, t0.Add(30*time.Minute))
	k2.ObserveProbe("unit-c.service", 6*time.Millisecond, true, t0.Add(31*time.Minute))
	if len(k2.State().Units) != 2 {
		t.Fatalf("expected MaxUnits cap 2, got %d", len(k2.State().Units))
	}

	// Read-only mode does not write state file.
	roPath := filepath.Join(t.TempDir(), "ro.json")
	ro := NewStandalone(Config{Enabled: true, StateFile: roPath}, "app1")
	ro.SetReadOnly(true)
	ro.RecordRestart("x.service", time.Second, true, t0)
	if _, err := os.Stat(roPath); !os.IsNotExist(err) {
		t.Fatalf("expected read-only keeper not to create %s", roPath)
	}
}
