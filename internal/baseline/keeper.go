package baseline

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

const saveThrottle = 60 * time.Second

// Keeper maintains bounded per-unit longitudinal baselines and reflex outcomes.
type Keeper struct {
	cfg      Config
	host     string
	readOnly bool

	mu       sync.Mutex
	state    State
	lastSave time.Time
	dirty    bool
}

// New creates a Keeper for a running node. Returns nil when cfg.Enabled is false.
func New(cfg Config, host string) *Keeper {
	if !cfg.Enabled {
		return nil
	}
	return NewStandalone(cfg, host)
}

// NewStandalone creates a Keeper regardless of cfg.Enabled (used by CLI inspection).
func NewStandalone(cfg Config, host string) *Keeper {
	cfg.applyDefaults()
	k := &Keeper{
		cfg:  cfg,
		host: host,
		state: State{
			Host:  host,
			Units: make(map[string]*UnitProfile),
		},
	}
	k.load()
	return k
}

// SetReadOnly prevents persisting changes back to disk.
func (k *Keeper) SetReadOnly(ro bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.readOnly = ro
	k.mu.Unlock()
}

// Config returns the effective (default-populated) config.
func (k *Keeper) Config() Config {
	if k == nil {
		return Config{}
	}
	return k.cfg
}

func (k *Keeper) load() {
	if k.cfg.StateFile == "" {
		return
	}
	data, err := os.ReadFile(k.cfg.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rhizod baseline: read state %s: %v", k.cfg.StateFile, err)
		}
		return
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		log.Printf("rhizod baseline: parse state %s: %v (starting fresh)", k.cfg.StateFile, err)
		return
	}
	if st.Units == nil {
		st.Units = make(map[string]*UnitProfile)
	}
	if st.Host == "" {
		st.Host = k.host
	}
	k.state = st
}

func (k *Keeper) saveLocked(now time.Time, force bool) {
	if k.readOnly || k.cfg.StateFile == "" {
		return
	}
	if !force && !k.dirty {
		return
	}
	if !force && !k.lastSave.IsZero() && now.Sub(k.lastSave) < saveThrottle {
		return
	}
	if err := os.MkdirAll(filepath.Dir(k.cfg.StateFile), 0o750); err != nil {
		log.Printf("rhizod baseline: mkdir state dir: %v", err)
		return
	}
	k.state.UpdatedAt = now.UTC()
	data, err := json.MarshalIndent(k.state, "", "  ")
	if err != nil {
		return
	}
	if err := durable.Replace(k.cfg.StateFile, append(data, '\n'), 0o640); err != nil {
		log.Printf("rhizod baseline: save state %s: %v", k.cfg.StateFile, err)
		return
	}
	k.lastSave = now
	k.dirty = false
}

func (k *Keeper) unitLocked(unit string, now time.Time) *UnitProfile {
	u, ok := k.state.Units[unit]
	if !ok {
		if len(k.state.Units) >= k.cfg.MaxUnits {
			k.evictOldestLocked()
		}
		u = &UnitProfile{
			Unit:      unit,
			FirstSeen: now.UTC(),
		}
		k.state.Units[unit] = u
	}
	u.LastSeen = now.UTC()
	return u
}

func (k *Keeper) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for name, p := range k.state.Units {
		if oldestKey == "" || p.LastSeen.Before(oldestTime) {
			oldestKey = name
			oldestTime = p.LastSeen
		}
	}
	if oldestKey != "" {
		delete(k.state.Units, oldestKey)
	}
}

func (k *Keeper) appendEventLocked(u *UnitProfile, ev OutcomeEvent) {
	u.Recent = append(u.Recent, ev)
	if len(u.Recent) > k.cfg.MaxEvents {
		u.Recent = slices.Clone(u.Recent[len(u.Recent)-k.cfg.MaxEvents:])
	}
}

// ObserveProbe records the latency of a healthy probe check. Saves are throttled.
func (k *Keeper) ObserveProbe(unit string, latency time.Duration, ok bool, now time.Time) {
	if k == nil || unit == "" || !ok {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.unitLocked(unit, now)
	u.ProbeLatencyMs.Observe(float64(latency.Microseconds())/1000.0, now)
	k.dirty = true
	k.saveLocked(now, false)
}

// RecordTransientRecovery records that a unit missed one or more probes and recovered without a restart.
func (k *Keeper) RecordTransientRecovery(unit string, now time.Time) {
	if k == nil || unit == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.unitLocked(unit, now)
	u.TransientRecoveries++
	k.appendEventLocked(u, OutcomeEvent{At: now, Action: "self_recover", Result: "transient"})
	k.dirty = true
	k.saveLocked(now, true)
}

// RecordHealthy marks a unit healthy and promotes a pending T1 restart to a durable cure
// once the relapse window has passed cleanly.
func (k *Keeper) RecordHealthy(unit string, now time.Time) {
	if k == nil || unit == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.unitLocked(unit, now)
	u.LastHealthyAt = now
	if u.AwaitingDurability && !u.LastRestartAt.IsZero() {
		held := now.Sub(u.LastRestartAt)
		if held >= time.Duration(k.cfg.RelapseWindowSec)*time.Second {
			u.AwaitingDurability = false
			u.Cures++
			u.ConsecutiveRelapses = 0
			k.appendEventLocked(u, OutcomeEvent{
				At:      now,
				Action:  "durable_verify",
				Result:  "ok",
				HeldSec: math.Round(held.Seconds()*10) / 10,
			})
			k.dirty = true
			k.saveLocked(now, true)
			return
		}
	}
	k.dirty = true
	k.saveLocked(now, false)
}

// RecordFailure records a unit failure (after probe patience) and detects relapses
// if the unit failed within RelapseWindowSec of a recent T1 restart.
func (k *Keeper) RecordFailure(unit string, now time.Time) (relapsed bool) {
	if k == nil || unit == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.unitLocked(unit, now)
	if !u.LastFailureAt.IsZero() && now.After(u.LastFailureAt) {
		u.MTBFSec.Observe(now.Sub(u.LastFailureAt).Seconds(), now)
	}
	u.LastFailureAt = now
	u.Failures++
	if u.AwaitingDurability && !u.LastRestartAt.IsZero() {
		held := now.Sub(u.LastRestartAt)
		if held < time.Duration(k.cfg.RelapseWindowSec)*time.Second {
			u.AwaitingDurability = false
			u.Relapses++
			u.ConsecutiveRelapses++
			relapsed = true
			k.appendEventLocked(u, OutcomeEvent{
				At:      now,
				Action:  "relapse",
				Result:  "relapsed",
				HeldSec: math.Round(held.Seconds()*10) / 10,
			})
		}
	}
	k.dirty = true
	k.saveLocked(now, true)
	return relapsed
}

// RecordRestart records the outcome and measured warmup duration of a T1 reflex restart.
func (k *Keeper) RecordRestart(unit string, warmup time.Duration, ok bool, now time.Time) {
	if k == nil || unit == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.unitLocked(unit, now)
	u.Restarts++
	u.LastRestartAt = now
	ws := math.Round(warmup.Seconds()*100) / 100
	result := "failed"
	if ok {
		result = "ok"
		u.WarmupSec.Observe(ws, now)
		u.AwaitingDurability = true
	} else {
		u.AwaitingDurability = false
		u.ConsecutiveRelapses++
	}
	k.appendEventLocked(u, OutcomeEvent{
		At:        now,
		Action:    "restart",
		Result:    result,
		WarmupSec: ws,
	})
	k.dirty = true
	k.saveLocked(now, true)
}

// Recommend computes clamped adaptive tuning advice for unit given its configured base values.
func (k *Keeper) Recommend(unit string, baseStartLimitSec, baseProbeFailures int) Recommendation {
	if baseStartLimitSec <= 0 {
		baseStartLimitSec = 30
	}
	if baseProbeFailures <= 0 {
		baseProbeFailures = 1
	}
	rec := Recommendation{
		Unit:          unit,
		StartLimitSec: baseStartLimitSec,
		ProbeFailures: baseProbeFailures,
	}
	if k == nil {
		return rec
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u, ok := k.state.Units[unit]
	if !ok {
		return rec
	}

	var reasons []string

	// 1. Adaptive warmup (start_limit_sec) based on observed successful restart durations.
	if u.WarmupSec.Count >= k.cfg.MinSamples {
		// Use mean + 2*stddev with a small safety margin over EWMA.
		target := max(u.WarmupSec.Mean+2*u.WarmupSec.StdDev(), u.WarmupSec.EWMA*1.25)
		secs := int(math.Ceil(target))
		secs = clamp(secs, k.cfg.MinStartLimitSec, k.cfg.MaxStartLimitSec)
		if secs != baseStartLimitSec {
			rec.StartLimitSec = secs
			rec.Adapted = true
			reasons = append(reasons, fmt.Sprintf("warmup mean=%.1fs ewma=%.1fs -> %ds", u.WarmupSec.Mean, u.WarmupSec.EWMA, secs))
		}
	}

	// 2. Adaptive transient probe patience (probe_failures).
	if u.TransientRecoveries >= 2 {
		// Increase patience gently up to MaxProbeFailures when transient blips are common.
		bump := 1
		if u.TransientRecoveries >= 5 {
			bump = 2
		}
		pf := clamp(baseProbeFailures+bump, k.cfg.MinProbeFailures, k.cfg.MaxProbeFailures)
		if pf != baseProbeFailures {
			rec.ProbeFailures = pf
			rec.Adapted = true
			reasons = append(reasons, fmt.Sprintf("%d transient recoveries -> probe_failures=%d", u.TransientRecoveries, pf))
		}
	}

	// 3. Fast-path T2 short-circuit for units that reliably relapse after T1 restarts.
	if u.ConsecutiveRelapses >= k.cfg.ShortCircuitRelapses {
		rec.ShortCircuitT2 = true
		rec.Adapted = true
		reasons = append(reasons, fmt.Sprintf("%d consecutive relapses/failures -> short-circuit to T2", u.ConsecutiveRelapses))
	}

	rec.Reason = strings.Join(reasons, "; ")
	return rec
}

// EffectiveStartLimit returns the start limit to use (adapted when cfg.Adapt is true)
// and a bool indicating whether the recommendation differs from baseSec.
func (k *Keeper) EffectiveStartLimit(unit string, baseSec int) (time.Duration, bool) {
	if baseSec <= 0 {
		baseSec = 30
	}
	if k == nil {
		return time.Duration(baseSec) * time.Second, false
	}
	rec := k.Recommend(unit, baseSec, 1)
	diff := rec.StartLimitSec != baseSec
	if k.cfg.Adapt && diff {
		return time.Duration(rec.StartLimitSec) * time.Second, true
	}
	return time.Duration(baseSec) * time.Second, diff
}

// EffectiveProbeFailures returns the probe failure threshold to use (adapted when cfg.Adapt is true)
// and a bool indicating whether the recommendation differs from base.
func (k *Keeper) EffectiveProbeFailures(unit string, base int) (int, bool) {
	if base <= 0 {
		base = 1
	}
	if k == nil {
		return base, false
	}
	rec := k.Recommend(unit, 30, base)
	diff := rec.ProbeFailures != base
	if k.cfg.Adapt && diff {
		return rec.ProbeFailures, true
	}
	return base, diff
}

// ShouldShortCircuitT2 returns true only when cfg.Adapt is enabled and the unit has exceeded ShortCircuitRelapses.
func (k *Keeper) ShouldShortCircuitT2(unit string) (bool, string) {
	if k == nil {
		return false, ""
	}
	rec := k.Recommend(unit, 30, 1)
	if !rec.ShortCircuitT2 {
		return false, ""
	}
	return k.cfg.Adapt, rec.Reason
}

// State returns a deep copy of the current baseline state.
func (k *Keeper) State() State {
	if k == nil {
		return State{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	out := State{
		Host:      k.state.Host,
		UpdatedAt: k.state.UpdatedAt,
		Units:     make(map[string]*UnitProfile, len(k.state.Units)),
	}
	for name, p := range k.state.Units {
		cp := *p
		cp.Recent = slices.Clone(p.Recent)
		out.Units[name] = &cp
	}
	return out
}

// Metrics renders Prometheus textfile metrics for local baselines and reflex efficacy.
func (k *Keeper) Metrics(role string) string {
	if k == nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	names := make([]string, 0, len(k.state.Units))
	for name := range k.state.Units {
		names = append(names, name)
	}
	slices.Sort(names)

	var b strings.Builder
	b.WriteString("# HELP rhizod_baseline_adapt_active 1 when adaptive baseline tuning is active, 0 for shadow mode.\n")
	b.WriteString("# TYPE rhizod_baseline_adapt_active gauge\n")
	adaptVal := 0
	if k.cfg.Adapt {
		adaptVal = 1
	}
	fmt.Fprintf(&b, "rhizod_baseline_adapt_active{role=%q} %d\n", role, adaptVal)

	if len(names) == 0 {
		return b.String()
	}

	b.WriteString("# HELP rhizod_baseline_probe_latency_ewma_ms EWMA probe latency in milliseconds.\n")
	b.WriteString("# TYPE rhizod_baseline_probe_latency_ewma_ms gauge\n")
	for _, name := range names {
		u := k.state.Units[name]
		if u.ProbeLatencyMs.Count > 0 {
			fmt.Fprintf(&b, "rhizod_baseline_probe_latency_ewma_ms{role=%q,unit=%q} %.3f\n", role, name, u.ProbeLatencyMs.EWMA)
		}
	}

	b.WriteString("# HELP rhizod_baseline_warmup_ewma_seconds EWMA successful T1 restart warmup duration in seconds.\n")
	b.WriteString("# TYPE rhizod_baseline_warmup_ewma_seconds gauge\n")
	for _, name := range names {
		u := k.state.Units[name]
		if u.WarmupSec.Count > 0 {
			fmt.Fprintf(&b, "rhizod_baseline_warmup_ewma_seconds{role=%q,unit=%q} %.3f\n", role, name, u.WarmupSec.EWMA)
		}
	}

	b.WriteString("# HELP rhizod_baseline_reflex_outcomes_total Cumulative local reflex outcomes per unit.\n")
	b.WriteString("# TYPE rhizod_baseline_reflex_outcomes_total counter\n")
	for _, name := range names {
		u := k.state.Units[name]
		fmt.Fprintf(&b, "rhizod_baseline_reflex_outcomes_total{role=%q,unit=%q,outcome=\"cure\"} %d\n", role, name, u.Cures)
		fmt.Fprintf(&b, "rhizod_baseline_reflex_outcomes_total{role=%q,unit=%q,outcome=\"failure\"} %d\n", role, name, u.Failures)
		fmt.Fprintf(&b, "rhizod_baseline_reflex_outcomes_total{role=%q,unit=%q,outcome=\"relapse\"} %d\n", role, name, u.Relapses)
		fmt.Fprintf(&b, "rhizod_baseline_reflex_outcomes_total{role=%q,unit=%q,outcome=\"transient\"} %d\n", role, name, u.TransientRecoveries)
	}

	b.WriteString("# HELP rhizod_baseline_short_circuit_recommended 1 when consecutive relapses justify skipping T1 straight to T2.\n")
	b.WriteString("# TYPE rhizod_baseline_short_circuit_recommended gauge\n")
	for _, name := range names {
		u := k.state.Units[name]
		sc := 0
		if u.ConsecutiveRelapses >= k.cfg.ShortCircuitRelapses {
			sc = 1
		}
		fmt.Fprintf(&b, "rhizod_baseline_short_circuit_recommended{role=%q,unit=%q} %d\n", role, name, sc)
	}
	return b.String()
}

// Text renders a human-readable summary of learned unit baselines and recommendations.
func (k *Keeper) Text() string {
	if k == nil {
		return "baseline disabled\n"
	}
	st := k.State()
	mode := "shadow"
	if k.cfg.Adapt {
		mode = "adapt"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (mode=%s)\n", cmp.Or(st.Host, "(unknown)"), mode)
	if st.UpdatedAt.IsZero() {
		b.WriteString("Last update: never\n")
	} else {
		fmt.Fprintf(&b, "Last update: %s\n", st.UpdatedAt.Local().Format(time.DateTime))
	}
	if len(st.Units) == 0 {
		b.WriteString("\nNo unit baselines recorded yet.\n")
		return b.String()
	}

	names := make([]string, 0, len(st.Units))
	for name := range st.Units {
		names = append(names, name)
	}
	slices.Sort(names)

	fmt.Fprintf(&b, "\nUnits (%d):\n", len(names))
	for _, name := range names {
		u := st.Units[name]
		fmt.Fprintf(&b, "  - %s: restarts=%d cures=%d failures=%d relapses=%d (consec=%d) transient=%d\n",
			name, u.Restarts, u.Cures, u.Failures, u.Relapses, u.ConsecutiveRelapses, u.TransientRecoveries)
		if u.ProbeLatencyMs.Count > 0 {
			fmt.Fprintf(&b, "    probe_ms: n=%d mean=%.2f ewma=%.2f sd=%.2f min=%.2f max=%.2f\n",
				u.ProbeLatencyMs.Count, u.ProbeLatencyMs.Mean, u.ProbeLatencyMs.EWMA, u.ProbeLatencyMs.StdDev(), u.ProbeLatencyMs.Min, u.ProbeLatencyMs.Max)
		}
		if u.WarmupSec.Count > 0 {
			fmt.Fprintf(&b, "    warmup_s: n=%d mean=%.2f ewma=%.2f sd=%.2f max=%.2f\n",
				u.WarmupSec.Count, u.WarmupSec.Mean, u.WarmupSec.EWMA, u.WarmupSec.StdDev(), u.WarmupSec.Max)
		}
		if u.MTBFSec.Count > 0 {
			fmt.Fprintf(&b, "    mtbf_s:   n=%d mean=%.0f ewma=%.0f\n",
				u.MTBFSec.Count, u.MTBFSec.Mean, u.MTBFSec.EWMA)
		}
		if rec := k.Recommend(name, 30, 1); rec.Adapted {
			fmt.Fprintf(&b, "    advice:   %s\n", rec.Reason)
		}
	}
	return b.String()
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
