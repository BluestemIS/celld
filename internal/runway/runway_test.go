package runway

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCollector struct {
	snap Snapshot
}

func (f *fakeCollector) Collect(context.Context, []string, []string, []string) (Snapshot, error) {
	return f.snap, nil
}

func TestComputeForecastConfidenceGatingAndRunway(t *testing.T) {
	base := int64(1_700_000_000)

	// 1. Short window -> not confident.
	short := &Series{
		Key:      "disk_bytes:/",
		Kind:     "disk_bytes",
		Target:   "/",
		Capacity: 100,
		Points: []Point{
			{At: base, Value: 50},
			{At: base + 60, Value: 51},
			{At: base + 120, Value: 52},
		},
	}
	if f := ComputeForecast(short, 6, 30, 72); f.Confident || f.Warning {
		t.Fatalf("expected short window not to be confident: %+v", f)
	}

	// 2. Clean linear growth: 10 units/hour, currently at 80/100 -> runway = 2.0h.
	growing := &Series{
		Key:      "disk_bytes:/",
		Kind:     "disk_bytes",
		Target:   "/",
		Capacity: 100,
		Points: []Point{
			{At: base, Value: 30},
			{At: base + 3600, Value: 40},
			{At: base + 7200, Value: 50},
			{At: base + 10800, Value: 60},
			{At: base + 14400, Value: 70},
			{At: base + 18000, Value: 80},
		},
	}
	f := ComputeForecast(growing, 6, 30, 24)
	if !f.Confident || !f.Warning {
		t.Fatalf("expected confident warning forecast: %+v", f)
	}
	if math.Abs(f.RunwayHours-2.0) > 1e-6 {
		t.Fatalf("expected 2.0h runway, got %.4f", f.RunwayHours)
	}
	if math.Abs(f.R2-1.0) > 1e-6 {
		t.Fatalf("expected R2=1.0, got %.4f", f.R2)
	}

	// 3. Flat/noisy oscillation -> not confident.
	noisy := &Series{
		Key:      "disk_bytes:/var",
		Kind:     "disk_bytes",
		Target:   "/var",
		Capacity: 100,
		Points: []Point{
			{At: base, Value: 50},
			{At: base + 1800, Value: 55},
			{At: base + 3600, Value: 49},
			{At: base + 5400, Value: 54},
			{At: base + 7200, Value: 48},
			{At: base + 9000, Value: 53},
		},
	}
	if fn := ComputeForecast(noisy, 6, 30, 24); fn.Confident || fn.Warning {
		t.Fatalf("expected noisy series not to be confident: %+v", fn)
	}
}

func TestKeeperPersistenceQuietWindowAndMetrics(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "runway.json")
	cfg := Config{
		Enabled:          true,
		StateFile:        stateFile,
		IntervalSec:      60,
		CheckpointLimit:  10,
		MinWindowMinutes: 30,
		MinPoints:        3,
		WarnHours:        10,
		DiskPaths:        []string{"/"},
	}

	col := &fakeCollector{}
	k := New(cfg, "app1", []string{"api.service"}, col)
	t0 := time.Date(2026, 12, 30, 2, 0, 0, 0, time.Local) // 02:00 local

	// Feed 3 samples over 2 hours: disk grows 10 GB/h from 60/100 to 80/100 -> 2h runway.
	for i, used := range []float64{60, 70, 80} {
		at := t0.Add(time.Duration(i) * time.Hour)
		col.snap = Snapshot{
			Disks:   []DiskSample{{Path: "/", BytesUsed: used, BytesTotal: 100, InodesUsed: 10, InodesTotal: 1000}},
			Units:   []UnitSample{{Unit: "api.service", RSSBytes: 100 * 1024 * 1024, OpenFDs: 42}},
			Certs:   []CertStatus{{Endpoint: "127.0.0.1:443", NotAfter: at.Add(15 * 24 * time.Hour), DaysLeft: 15, CheckedAt: at}},
			Load1:   0.15 + float64(i)*0.2,
			HasLoad: true,
		}
		if _, err := k.Sample(context.Background(), at); err != nil {
			t.Fatal(err)
		}
	}

	// Reload from disk.
	k2 := New(cfg, "app1", []string{"api.service"}, col)
	sh, eh, ok := k2.QuietWindow()
	if !ok || sh != 2 || eh != 4 {
		t.Fatalf("expected learned quiet window 02:00-04:00, got %02d-%02d ok=%v", sh, eh, ok)
	}

	m := k2.Metrics("serve")
	if !strings.Contains(m, `rhizod_runway_warning{role="serve",kind="disk_bytes",target="/"} 1`) ||
		!strings.Contains(m, `rhizod_runway_hours{role="serve",kind="disk_bytes",target="/"} 2.00`) ||
		!strings.Contains(m, `rhizod_runway_tls_cert_days_left{role="serve",endpoint="127.0.0.1:443"} 15.00`) {
		t.Fatalf("unexpected metrics:\n%s", m)
	}

	txt := k2.Text()
	if !strings.Contains(txt, "WARNING runway=2.0h") || !strings.Contains(txt, "02:00–04:00 local") {
		t.Fatalf("unexpected text output:\n%s", txt)
	}

	// Read-only mode must not write.
	roPath := filepath.Join(t.TempDir(), "ro.json")
	ro := NewStandalone(Config{Enabled: true, StateFile: roPath}, "app1", nil, col)
	ro.SetReadOnly(true)
	if _, err := ro.Sample(context.Background(), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(roPath); !os.IsNotExist(err) {
		t.Fatalf("expected read-only keeper not to create %s", roPath)
	}
}
