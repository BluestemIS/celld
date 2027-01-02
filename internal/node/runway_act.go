package node

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/runway"
)

func inQuietWindow(hour, startHour, endHour int) bool {
	if startHour == endHour {
		return true
	}
	if startHour < endHour {
		return hour >= startHour && hour < endHour
	}
	// Wrap past midnight (e.g., 23 -> 01).
	return hour >= startHour || hour < endHour
}

func (c *Node) maybeRunwayAct(ctx context.Context, now time.Time, paused, safeIsland bool) {
	if c.nc == nil {
		return
	}
	c.maybeRunwayActWithGate(ctx, now, c.nc.Gate(), paused, safeIsland)
}

func (c *Node) maybeRunwayActWithGate(ctx context.Context, now time.Time, gate *authority.Gate, paused, safeIsland bool) {
	if c.runway == nil || gate == nil || paused || safeIsland {
		return
	}
	if gate.Mode() != authority.Enforce {
		return
	}
	cfg := c.cfg.Runway
	if !cfg.AutoClean && !cfg.AutoReload {
		return
	}
	forecasts := c.runway.Forecasts()
	if len(forecasts) == 0 {
		return
	}

	// 2.1 Disk / inode exhaustion -> argument-free execd clean_ephemeral.
	if cfg.AutoClean && gate.Allow(executor.OpCleanEphemeral, "ephemeral") {
		if _, open := c.breaker.IsOpen("clean_ephemeral", "", now); open {
			return
		}
		thresh := cfg.AutoCleanThresholdHours
		if thresh <= 0 {
			thresh = 48
		}
		cool := time.Duration(cfg.AutoCleanCooldownSec) * time.Second
		if cool <= 0 {
			cool = 6 * time.Hour
		}
		var hit *runway.Forecast
		for i := range forecasts {
			f := &forecasts[i]
			if (f.Kind == "disk_bytes" || f.Kind == "disk_inodes") && f.Confident && f.Warning && f.RunwayHours >= 0 && f.RunwayHours <= thresh {
				hit = f
				break
			}
		}
		if hit != nil {
			c.mu.Lock()
			due := c.runwayLastClean.IsZero() || now.Sub(c.runwayLastClean) >= cool
			if due {
				c.runwayLastClean = now
			}
			c.mu.Unlock()
			if due {
				err := c.hands.CleanEphemeral(ctx)
				result := "ok"
				detail := fmt.Sprintf("kind=%s target=%s runway_hours=%.1f r2=%.2f", hit.Kind, hit.Target, hit.RunwayHours, hit.R2)
				if err != nil {
					result = "err"
					detail += " err=" + err.Error()
				} else {
					_, _ = c.runway.Sample(ctx, now)
				}
				c.incRunwayAct("clean_ephemeral", result)
				if c.nc != nil {
					c.audit(protocol.AuditEvent{
						Event:      "proactive_clean_ephemeral",
						IncidentID: protocol.NewIncidentID(),
						Action:     executor.OpCleanEphemeral,
						Result:     result,
						Detail:     detail,
					})
				}
			}
		}
	}

	// 2.2 RSS / FD leak -> quiet-window graceful reload (explicit allowlist only).
	if cfg.AutoReload && len(cfg.AutoReloadUnits) > 0 {
		thresh := cfg.AutoReloadThresholdHours
		if thresh <= 0 {
			thresh = 24
		}
		cool := time.Duration(cfg.AutoReloadCooldownSec) * time.Second
		if cool <= 0 {
			cool = 12 * time.Hour
		}
		qStart, qEnd, hasQuiet := c.runway.QuietWindow()
		nowHour := now.Local().Hour()
		for _, f := range forecasts {
			if (f.Kind != "unit_rss" && f.Kind != "unit_fds") || !f.Confident || !f.Warning || f.RunwayHours < 0 || f.RunwayHours > thresh {
				continue
			}
			unitName := f.Target
			if !slices.Contains(cfg.AutoReloadUnits, unitName) {
				continue
			}
			var ucfg *UnitConfig
			for i := range c.cfg.Units {
				if c.cfg.Units[i].Name == unitName {
					ucfg = &c.cfg.Units[i]
					break
				}
			}
			if ucfg == nil || ucfg.Observe {
				continue
			}
			if c.maintenance != nil && c.maintenance.IsSuppressed(c.cfg.Host, unitName, executor.OpReloadUnit, now.UTC()) {
				continue
			}
			if !gate.Allow(executor.OpReloadUnit, unitName) {
				continue
			}
			if _, open := c.breaker.IsOpen("reload_unit", unitName, now); open {
				continue
			}
			// Peer-group guard: avoid reloading while any sibling in selfcare.group is unhealthy or paused.
			if len(c.cfg.SelfCare.Group) > 1 && c.nc != nil {
				if !c.nc.Connected() {
					continue
				}
				peers, err := c.nc.ListHeartbeats()
				if err != nil {
					continue
				}
				siblingBad := false
				for _, p := range peers {
					if p.Host == c.cfg.Host || !slices.Contains(c.cfg.SelfCare.Group, p.Host) {
						continue
					}
					if !p.Healthy || p.Paused || p.SafeIsland {
						siblingBad = true
						break
					}
				}
				if siblingBad {
					continue
				}
			}
			// Require learned quiet window unless exhaustion is imminent (<= 4h).
			if f.RunwayHours > 4 {
				if !hasQuiet || !inQuietWindow(nowHour, qStart, qEnd) {
					continue
				}
			}
			c.mu.Lock()
			if c.runwayLastReload == nil {
				c.runwayLastReload = make(map[string]time.Time)
			}
			last := c.runwayLastReload[unitName]
			due := last.IsZero() || now.Sub(last) >= cool
			if due {
				c.runwayLastReload[unitName] = now
			}
			c.mu.Unlock()
			if !due {
				continue
			}
			incID := protocol.NewIncidentID()
			err := c.hands.Reload(ctx, unitName, incID)
			result := "ok"
			detail := fmt.Sprintf("kind=%s runway_hours=%.1f r2=%.2f quiet=%02d-%02d", f.Kind, f.RunwayHours, f.R2, qStart, qEnd)
			if err != nil {
				result = "err"
				detail += " err=" + err.Error()
			}
			c.incRunwayAct("reload_unit", result)
			if c.nc != nil {
				c.audit(protocol.AuditEvent{
					Event:      "proactive_reload_unit",
					IncidentID: incID,
					Unit:       unitName,
					Action:     executor.OpReloadUnit,
					Result:     result,
					Detail:     detail,
				})
			}
		}
	}
}

func (c *Node) incRunwayAct(action, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runwayActCounts == nil {
		c.runwayActCounts = make(map[string]int64)
	}
	c.runwayActCounts[action+"\x00"+result]++
}

func (c *Node) runwayActMetrics(role string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.runwayActCounts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# HELP rhizod_runway_proactive_actions_total Total Tier-1.5 proactive runway actions.\n")
	b.WriteString("# TYPE rhizod_runway_proactive_actions_total counter\n")
	for k, v := range c.runwayActCounts {
		parts := strings.SplitN(k, "\x00", 2)
		if len(parts) != 2 {
			continue
		}
		fmt.Fprintf(&b, "rhizod_runway_proactive_actions_total{role=%q,action=%q,result=%q} %d\n", role, parts[0], parts[1], v)
	}
	return b.String()
}
