package fleet

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// BreakerConfig tunes the decentralized fleet-wide action/relapse circuit breaker.
type BreakerConfig struct {
	Window        time.Duration // rolling event window; default 30m
	Cooldown      time.Duration // how long a tripped breaker stays open; default 30m
	GroupMaxHosts int           // distinct hosts in same group before trip; default 2
	FleetMaxHosts int           // distinct hosts fleet-wide before trip; default 3
}

func (c *BreakerConfig) applyDefaults() {
	if c.Window <= 0 {
		c.Window = 30 * time.Minute
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Minute
	}
	if c.GroupMaxHosts <= 0 {
		c.GroupMaxHosts = 2
	}
	if c.FleetMaxHosts <= 0 {
		c.FleetMaxHosts = 3
	}
}

// BreakerKey identifies a scoped action class and unit.
type BreakerKey struct {
	Action string
	Unit   string
}

// BreakerTrip reports a newly opened circuit breaker.
type BreakerTrip struct {
	Key    BreakerKey
	Scope  string   // "group:<name>" or "fleet"
	Hosts  []string // distinct hosts that contributed
	OpenAt time.Time
	Until  time.Time
}

type breakerEvent struct {
	at    time.Time
	host  string
	group string
}

// Breaker tracks recent fleet-wide remediation and relapse events per (action, unit)
// and trips open when too many distinct hosts trigger in a rolling window.
type Breaker struct {
	mu     sync.Mutex
	cfg    BreakerConfig
	events map[BreakerKey][]breakerEvent
	open   map[BreakerKey]BreakerTrip
}

// NewBreaker creates a decentralized fleet circuit breaker.
func NewBreaker(cfg BreakerConfig) *Breaker {
	cfg.applyDefaults()
	return &Breaker{
		cfg:    cfg,
		events: make(map[BreakerKey][]breakerEvent),
		open:   make(map[BreakerKey]BreakerTrip),
	}
}

// Record records a remediation or relapse event from host (with optional selfcare group).
// Returns (trip, true) if this event newly opened the breaker for (action, unit).
func (b *Breaker) Record(action, unit, host, group string, now time.Time) (BreakerTrip, bool) {
	if b == nil {
		return BreakerTrip{}, false
	}
	action = strings.TrimSpace(action)
	unit = strings.TrimSpace(unit)
	host = strings.TrimSpace(host)
	group = strings.TrimSpace(group)
	if action == "" || host == "" {
		return BreakerTrip{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := BreakerKey{Action: action, Unit: unit}

	b.mu.Lock()
	defer b.mu.Unlock()

	if existing, ok := b.open[key]; ok {
		if now.Before(existing.Until) {
			return BreakerTrip{}, false
		}
		delete(b.open, key)
	}

	cutoff := now.Add(-b.cfg.Window)
	prev := b.events[key]
	kept := prev[:0]
	for _, ev := range prev {
		if ev.at.After(cutoff) {
			kept = append(kept, ev)
		}
	}
	kept = append(kept, breakerEvent{at: now, host: host, group: group})
	b.events[key] = kept

	fleetHosts := make(map[string]bool)
	groupHosts := make(map[string]map[string]bool)
	for _, ev := range kept {
		fleetHosts[ev.host] = true
		if ev.group != "" {
			if groupHosts[ev.group] == nil {
				groupHosts[ev.group] = make(map[string]bool)
			}
			groupHosts[ev.group][ev.host] = true
		}
	}

	if group != "" && len(groupHosts[group]) >= b.cfg.GroupMaxHosts {
		hosts := sortedKeys(groupHosts[group])
		trip := BreakerTrip{
			Key:    key,
			Scope:  "group:" + group,
			Hosts:  hosts,
			OpenAt: now,
			Until:  now.Add(b.cfg.Cooldown),
		}
		b.open[key] = trip
		return trip, true
	}
	if len(fleetHosts) >= b.cfg.FleetMaxHosts {
		hosts := sortedKeys(fleetHosts)
		trip := BreakerTrip{
			Key:    key,
			Scope:  "fleet",
			Hosts:  hosts,
			OpenAt: now,
			Until:  now.Add(b.cfg.Cooldown),
		}
		b.open[key] = trip
		return trip, true
	}
	return BreakerTrip{}, false
}

// IsOpen reports whether the breaker for (action, unit) is currently open.
func (b *Breaker) IsOpen(action, unit string, now time.Time) (BreakerTrip, bool) {
	if b == nil {
		return BreakerTrip{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := BreakerKey{Action: strings.TrimSpace(action), Unit: strings.TrimSpace(unit)}
	b.mu.Lock()
	defer b.mu.Unlock()
	trip, ok := b.open[key]
	if !ok {
		return BreakerTrip{}, false
	}
	if !now.Before(trip.Until) {
		delete(b.open, key)
		return BreakerTrip{}, false
	}
	return trip, true
}

// Reset closes an open breaker and clears its rolling window (e.g., on operator unpause).
func (b *Breaker) Reset(action, unit string) {
	if b == nil {
		return
	}
	key := BreakerKey{Action: strings.TrimSpace(action), Unit: strings.TrimSpace(unit)}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.open, key)
	delete(b.events, key)
}

// ResetAll closes all open breakers and clears all rolling windows.
func (b *Breaker) ResetAll() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.open)
	clear(b.events)
}

// Metrics renders Prometheus gauges for currently open circuit breakers.
func (b *Breaker) Metrics(role string, now time.Time) string {
	if b == nil {
		return ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var active []BreakerTrip
	for k, trip := range b.open {
		if now.Before(trip.Until) {
			active = append(active, trip)
		} else {
			delete(b.open, k)
		}
	}
	if len(active) == 0 {
		return ""
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].Scope != active[j].Scope {
			return active[i].Scope < active[j].Scope
		}
		if active[i].Key.Action != active[j].Key.Action {
			return active[i].Key.Action < active[j].Key.Action
		}
		return active[i].Key.Unit < active[j].Key.Unit
	})
	var sb strings.Builder
	sb.WriteString("# HELP rhizod_fleet_breaker_open Open decentralized fleet circuit breakers.\n")
	sb.WriteString("# TYPE rhizod_fleet_breaker_open gauge\n")
	for _, t := range active {
		fmt.Fprintf(&sb, "rhizod_fleet_breaker_open{role=%q,scope=%q,action=%q,unit=%q} 1\n", role, t.Scope, t.Key.Action, t.Key.Unit)
	}
	return sb.String()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
