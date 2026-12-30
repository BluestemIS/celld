package perimeter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pfInfo = "Status: Enabled for 1 days 03:00:10           Debug: Urgent\n  current entries                      312               \n"

func TestPFStatusFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pf")
	now := time.Now()
	write := func(text string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if st, err := readPFStatus(path, now); err == nil || !st.Unknown {
		t.Errorf("no file: %+v %v", st, err)
	}
	for _, c := range []struct {
		name, text string
		at         time.Time
		want       PFStatus
	}{
		{"enabled", pfInfo, now, PFStatus{Enabled: true, States: 312, Detail: "enabled (states=312)"}},
		{"a run was missed", pfInfo, now.Add(-2 * time.Minute), PFStatus{Enabled: true, States: 312, Detail: "enabled (states=312)"}},
		{"disabled", "Status: Disabled for 0 days 00:00:03\n  current entries  0\n", now, PFStatus{Detail: "disabled"}},
	} {
		write(c.text, c.at)
		if got, err := readPFStatus(path, now); err != nil || got != c.want {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
	}
	for name, c := range map[string]struct {
		text string
		at   time.Time
	}{
		"old":           {pfInfo, now.Add(-4 * time.Minute)},
		"future":        {pfInfo, now.Add(time.Hour)},
		"empty":         {"", now},
		"error message": {"pfctl: /dev/pf: Permission denied\n", now},
	} {
		write(c.text, c.at)
		if got, _ := readPFStatus(path, now); !got.Unknown || got.Enabled {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

type pfProbe struct {
	ProbeRunner
	st  PFStatus
	err error
}

func (p *pfProbe) CheckPF(context.Context) (PFStatus, error) { return p.st, p.err }

// What the sensor cannot read is neither enabled nor disabled, and no reason for a symptom.
func TestUnknownPFIsNotDisabled(t *testing.T) {
	metrics := filepath.Join(t.TempDir(), "p.prom")
	probe := &pfProbe{err: os.ErrPermission}
	s := New(Config{CheckPF: true, MetricsFile: metrics}, nil, probe)
	read := func() string {
		data, err := os.ReadFile(metrics)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	snap := s.PollOnce(context.Background())
	if snap.Healthy || snap.Units["pf"] != "unknown" || len(s.unhealthy) != 0 {
		t.Errorf("%+v %v", snap, s.unhealthy)
	}
	if m := read(); !strings.Contains(m, "rhizod_perimeter_pf_known 0\n") || strings.Contains(m, "rhizod_perimeter_pf_enabled ") {
		t.Error(m)
	}
	probe.st, probe.err = PFStatus{Enabled: true, States: 7}, nil
	if snap = s.PollOnce(context.Background()); !snap.Healthy || snap.Units["pf"] != "enabled" {
		t.Errorf("%+v", snap)
	}
	if m := read(); !strings.Contains(m, "rhizod_perimeter_pf_known 1\n") || !strings.Contains(m, "rhizod_perimeter_pf_enabled 1\n") {
		t.Error(m)
	}
	probe.st = PFStatus{Detail: "disabled"}
	if snap = s.PollOnce(context.Background()); snap.Healthy || snap.Units["pf"] != "disabled" || !s.unhealthy["pf"] {
		t.Errorf("%+v %v", snap, s.unhealthy)
	}
}
