package runway

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

// Keeper maintains bounded rolling checkpoints, computes linear-trend runway forecasts,
// learns a 24-hour local load profile, and exports Prometheus metrics.
type Keeper struct {
	cfg      Config
	host     string
	units    []string
	col      Collector
	readOnly bool

	mu       sync.Mutex
	state    State
	lastScan time.Time
}

// New constructs a Keeper for a running node. Returns nil when cfg.Enabled is false.
func New(cfg Config, host string, units []string, col Collector) *Keeper {
	if !cfg.Enabled {
		return nil
	}
	return NewStandalone(cfg, host, units, col)
}

// NewStandalone constructs a Keeper regardless of cfg.Enabled (used by CLI `rhizod runway`).
func NewStandalone(cfg Config, host string, units []string, col Collector) *Keeper {
	cfg.applyDefaults()
	if col == nil {
		col = NewCollector()
	}
	k := &Keeper{
		cfg:   cfg,
		host:  host,
		units: slices.Clone(units),
		col:   col,
		state: State{
			Host:   host,
			Series: make(map[string]*Series),
			Certs:  make(map[string]CertStatus),
		},
	}
	k.load()
	return k
}

// SetReadOnly disables writing state back to disk (used by CLI inspection).
func (k *Keeper) SetReadOnly(ro bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.readOnly = ro
	k.mu.Unlock()
}

func (k *Keeper) load() {
	if k.cfg.StateFile == "" {
		return
	}
	data, err := os.ReadFile(k.cfg.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rhizod runway: read state %s: %v", k.cfg.StateFile, err)
		}
		return
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		log.Printf("rhizod runway: parse state %s: %v (starting fresh)", k.cfg.StateFile, err)
		return
	}
	if st.Series == nil {
		st.Series = make(map[string]*Series)
	}
	if st.Certs == nil {
		st.Certs = make(map[string]CertStatus)
	}
	if st.Host == "" {
		st.Host = k.host
	}
	k.state = st
}

func (k *Keeper) saveLocked() {
	if k.readOnly || k.cfg.StateFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(k.cfg.StateFile), 0o750); err != nil {
		log.Printf("rhizod runway: mkdir state dir: %v", err)
		return
	}
	data, err := json.MarshalIndent(k.state, "", "  ")
	if err != nil {
		return
	}
	if err := durable.Replace(k.cfg.StateFile, append(data, '\n'), 0o640); err != nil {
		log.Printf("rhizod runway: save state %s: %v", k.cfg.StateFile, err)
	}
}

// Due reports whether it is time to take another checkpoint.
func (k *Keeper) Due(now time.Time) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.lastScan.IsZero() {
		return true
	}
	return now.Sub(k.lastScan) >= time.Duration(k.cfg.IntervalSec)*time.Second
}

func (k *Keeper) appendPointLocked(key, kind, target string, at int64, val, cap float64) {
	s, ok := k.state.Series[key]
	if !ok {
		if len(k.state.Series) >= k.cfg.MaxSeries {
			return
		}
		s = &Series{Key: key, Kind: kind, Target: target, Capacity: cap}
		k.state.Series[key] = s
	}
	if cap > 0 {
		s.Capacity = cap
	}
	s.Points = append(s.Points, Point{At: at, Value: val})
	if len(s.Points) > k.cfg.CheckpointLimit {
		s.Points = slices.Clone(s.Points[len(s.Points)-k.cfg.CheckpointLimit:])
	}
}

// Sample collects one read-only snapshot, folds it into rolling checkpoints and the 24-hour
// load histogram, and persists atomically.
func (k *Keeper) Sample(ctx context.Context, now time.Time) (State, error) {
	if k == nil {
		return State{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	snap, err := k.col.Collect(ctx, k.cfg.DiskPaths, k.cfg.TLSEndpoints, k.units)
	if err != nil {
		return State{}, err
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	k.lastScan = now
	k.state.Host = k.host
	k.state.ScannedAt = now
	ts := now.Unix()

	for _, d := range snap.Disks {
		k.appendPointLocked("disk_bytes:"+d.Path, "disk_bytes", d.Path, ts, d.BytesUsed, d.BytesTotal)
		if d.InodesTotal > 0 {
			k.appendPointLocked("disk_inodes:"+d.Path, "disk_inodes", d.Path, ts, d.InodesUsed, d.InodesTotal)
		}
	}
	for _, u := range snap.Units {
		if u.RSSBytes > 0 {
			k.appendPointLocked("unit_rss:"+u.Unit, "unit_rss", u.Unit, ts, u.RSSBytes, k.cfg.UnitRSSLimitBytes)
		}
		if u.OpenFDs > 0 {
			k.appendPointLocked("unit_fds:"+u.Unit, "unit_fds", u.Unit, ts, u.OpenFDs, k.cfg.UnitFDLimit)
		}
	}
	for _, c := range snap.Certs {
		k.state.Certs[c.Endpoint] = c
	}
	if snap.HasLoad {
		h := now.Local().Hour()
		b := k.state.Hours[h]
		b.Samples++
		if b.Samples == 1 {
			b.LoadMean = snap.Load1
		} else {
			b.LoadMean = 0.2*snap.Load1 + 0.8*b.LoadMean
		}
		k.state.Hours[h] = b
	}

	k.saveLocked()
	return k.cloneStateLocked(), nil
}

// Forecasts returns linear-trend forecasts for all tracked series, sorted by key.
func (k *Keeper) Forecasts() []Forecast {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]Forecast, 0, len(k.state.Series))
	for _, s := range k.state.Series {
		out = append(out, ComputeForecast(s, k.cfg.MinPoints, float64(k.cfg.MinWindowMinutes), k.cfg.WarnHours))
	}
	slices.SortFunc(out, func(a, b Forecast) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// QuietWindow returns the lowest-load contiguous 2-hour local window learned so far.
func (k *Keeper) QuietWindow() (startHour, endHour int, ok bool) {
	if k == nil {
		return 0, 0, false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return QuietWindow(k.state.Hours)
}

func (k *Keeper) cloneStateLocked() State {
	out := State{
		Host:      k.state.Host,
		ScannedAt: k.state.ScannedAt,
		Series:    make(map[string]*Series, len(k.state.Series)),
		Certs:     make(map[string]CertStatus, len(k.state.Certs)),
		Hours:     k.state.Hours,
	}
	for key, s := range k.state.Series {
		cp := *s
		cp.Points = slices.Clone(s.Points)
		out.Series[key] = &cp
	}
	for ep, c := range k.state.Certs {
		out.Certs[ep] = c
	}
	return out
}

// State returns a deep copy of the current runway state.
func (k *Keeper) State() State {
	if k == nil {
		return State{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cloneStateLocked()
}

// Metrics formats Prometheus textfile metrics for runway forecasting and TLS cert expiry.
func (k *Keeper) Metrics(role string) string {
	if k == nil {
		return ""
	}
	forecasts := k.Forecasts()
	st := k.State()

	var b strings.Builder
	b.WriteString("# HELP rhizod_runway_last_scan_timestamp_seconds Unix timestamp of the last runway checkpoint.\n")
	b.WriteString("# TYPE rhizod_runway_last_scan_timestamp_seconds gauge\n")
	ts := float64(0)
	if !st.ScannedAt.IsZero() {
		ts = float64(st.ScannedAt.Unix())
	}
	fmt.Fprintf(&b, "rhizod_runway_last_scan_timestamp_seconds{role=%q} %.0f\n", role, ts)

	if len(forecasts) > 0 {
		b.WriteString("# HELP rhizod_runway_warning 1 when a tracked resource has a confident exhaustion forecast within warn_hours.\n")
		b.WriteString("# TYPE rhizod_runway_warning gauge\n")
		for _, f := range forecasts {
			w := 0
			if f.Warning {
				w = 1
			}
			fmt.Fprintf(&b, "rhizod_runway_warning{role=%q,kind=%q,target=%q} %d\n", role, f.Kind, f.Target, w)
		}

		var hrs []string
		for _, f := range forecasts {
			if f.Confident && f.RunwayHours >= 0 {
				hrs = append(hrs, fmt.Sprintf("rhizod_runway_hours{role=%q,kind=%q,target=%q} %.2f\n", role, f.Kind, f.Target, f.RunwayHours))
			}
		}
		if len(hrs) > 0 {
			b.WriteString("# HELP rhizod_runway_hours Estimated hours until resource exhaustion (linear trend, confidence-gated).\n")
			b.WriteString("# TYPE rhizod_runway_hours gauge\n")
			for _, line := range hrs {
				b.WriteString(line)
			}
		}
	}

	if len(st.Certs) > 0 {
		eps := make([]string, 0, len(st.Certs))
		for ep := range st.Certs {
			eps = append(eps, ep)
		}
		slices.Sort(eps)
		var lines []string
		for _, ep := range eps {
			c := st.Certs[ep]
			if c.Error == "" && !c.NotAfter.IsZero() {
				lines = append(lines, fmt.Sprintf("rhizod_runway_tls_cert_days_left{role=%q,endpoint=%q} %.2f\n", role, ep, c.DaysLeft))
			}
		}
		if len(lines) > 0 {
			b.WriteString("# HELP rhizod_runway_tls_cert_days_left Days remaining until local TLS certificate expiration.\n")
			b.WriteString("# TYPE rhizod_runway_tls_cert_days_left gauge\n")
			for _, line := range lines {
				b.WriteString(line)
			}
		}
	}
	return b.String()
}

// Text renders a human-readable summary of tracked series, forecasts, certs, and learned quiet window.
func (k *Keeper) Text() string {
	if k == nil {
		return "runway disabled\n"
	}
	st := k.State()
	forecasts := k.Forecasts()
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s\n", cmp.Or(st.Host, "(unknown)"))
	if st.ScannedAt.IsZero() {
		b.WriteString("Last scan: never\n")
	} else {
		fmt.Fprintf(&b, "Last scan: %s\n", st.ScannedAt.Local().Format(time.DateTime))
	}
	if sh, eh, ok := QuietWindow(st.Hours); ok {
		fmt.Fprintf(&b, "Learned quiet window: %02d:00–%02d:00 local\n", sh, eh)
	}

	fmt.Fprintf(&b, "\nForecasts (%d):\n", len(forecasts))
	if len(forecasts) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, f := range forecasts {
		status := "insufficient-data"
		if f.Confident {
			status = fmt.Sprintf("runway=%.1fh (R²=%.2f)", f.RunwayHours, f.R2)
			if f.Warning {
				status = "WARNING " + status
			}
		} else if f.Points >= k.cfg.MinPoints && f.WindowMinutes >= float64(k.cfg.MinWindowMinutes) {
			status = fmt.Sprintf("stable/no-trend (slope=%.2f/h R²=%.2f)", f.SlopePerHour, f.R2)
		}
		if f.Capacity > 0 {
			pct := (f.Current / f.Capacity) * 100
			fmt.Fprintf(&b, "  - %s: %.1f%% used (n=%d) %s\n", f.Key, pct, f.Points, status)
		} else {
			fmt.Fprintf(&b, "  - %s: current=%.0f (n=%d) %s\n", f.Key, f.Current, f.Points, status)
		}
	}

	if len(st.Certs) > 0 {
		fmt.Fprintf(&b, "\nTLS Certificates (%d):\n", len(st.Certs))
		eps := make([]string, 0, len(st.Certs))
		for ep := range st.Certs {
			eps = append(eps, ep)
		}
		slices.Sort(eps)
		for _, ep := range eps {
			c := st.Certs[ep]
			if c.Error != "" {
				fmt.Fprintf(&b, "  - %s: error=%s\n", ep, c.Error)
			} else {
				fmt.Fprintf(&b, "  - %s: %.1f days left (expires %s)\n", ep, c.DaysLeft, c.NotAfter.Format(time.RFC3339))
			}
		}
	}
	return b.String()
}
