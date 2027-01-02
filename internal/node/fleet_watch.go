package node

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/fleet"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

const (
	peerRosterMaxAge   = 24 * time.Hour
	watchdogSeenMaxAge = time.Hour
)

func (c *Node) hostGroup(host string) string {
	if len(c.cfg.SelfCare.Group) > 1 && slices.Contains(c.cfg.SelfCare.Group, host) {
		return strings.Join(c.cfg.SelfCare.Group, ",")
	}
	return ""
}

// recordFleetAudit feeds a mesh audit event into this node's decentralized circuit breaker.
// Returns (trip, true) if this event newly opened the breaker.
func (c *Node) recordFleetAudit(ev protocol.AuditEvent, now time.Time) (fleet.BreakerTrip, bool) {
	if c.breaker == nil || ev.Host == "" {
		return fleet.BreakerTrip{}, false
	}
	var action string
	switch ev.Event {
	case "antibody_relapsed", "relapsed":
		action = "relapsed"
	case "undone", "rolled_back":
		action = "undone"
	case "proactive_clean_ephemeral":
		action = "clean_ephemeral"
	case "proactive_reload_unit":
		action = "reload_unit"
	case "t2_proposal_sent":
		action = "change"
	default:
		return fleet.BreakerTrip{}, false
	}
	trip, tripped := c.breaker.Record(action, ev.Unit, ev.Host, c.hostGroup(ev.Host), now)
	if tripped && c.nc != nil {
		c.audit(protocol.AuditEvent{
			Event:      "breaker_tripped",
			IncidentID: fmt.Sprintf("breaker-%s-%s-%d", trip.Key.Action, trip.Key.Unit, now.UTC().Unix()/1800),
			Unit:       trip.Key.Unit,
			Action:     trip.Key.Action,
			Result:     "open",
			Detail:     fmt.Sprintf("scope=%s hosts=%s until=%s", trip.Scope, strings.Join(trip.Hosts, ","), trip.Until.UTC().Format(time.RFC3339)),
		})
	}
	return trip, tripped
}

// updatePeerRoster refreshes the bounded cached peer roster so peers that go silent
// past 2 minutes remain visible to AssignWatchdogs for staleness detection.
func (c *Node) updatePeerRoster(peers []protocol.Heartbeat, now time.Time) []protocol.Heartbeat {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peerRoster == nil {
		c.peerRoster = make(map[string]protocol.Heartbeat)
	}
	for _, p := range peers {
		if p.Host == "" {
			continue
		}
		if prev, ok := c.peerRoster[p.Host]; !ok || p.Timestamp.After(prev.Timestamp) {
			c.peerRoster[p.Host] = p
		}
	}
	out := make([]protocol.Heartbeat, 0, len(c.peerRoster))
	for h, p := range c.peerRoster {
		if !p.Timestamp.IsZero() && now.Sub(p.Timestamp) > peerRosterMaxAge {
			delete(c.peerRoster, h)
			continue
		}
		out = append(out, p)
	}
	return out
}

// evaluatePeerWatchdogs checks whether any peer assigned to this host via rendezvous hashing
// has gone silent past staleAfter while this observer is healthy. Returns deduplicated
// peer_silent audit events (at most one per peer per 15-minute bucket).
func (c *Node) evaluatePeerWatchdogs(peers []protocol.Heartbeat, now time.Time, selfHealthy bool, staleAfter time.Duration) []protocol.AuditEvent {
	if !selfHealthy || len(peers) == 0 {
		return nil
	}
	if staleAfter <= 0 {
		staleAfter = 45 * time.Second
	}
	// Pass a fresh-stamped copy into AssignWatchdogs so peers silent >2m stay assigned
	// while we evaluate staleness against their real Timestamp.
	rosterForAssign := make([]protocol.Heartbeat, len(peers))
	byHost := make(map[string]protocol.Heartbeat, len(peers))
	for i, p := range peers {
		byHost[p.Host] = p
		cp := p
		cp.Timestamp = now
		rosterForAssign[i] = cp
	}
	assignments := fleet.AssignWatchdogs(c.cfg.Host, rosterForAssign, now, 2)
	if len(assignments) == 0 {
		return nil
	}
	bucket := now.UTC().Unix() / 900 // 15-minute dedup bucket
	var out []protocol.AuditEvent
	for _, a := range assignments {
		p, ok := byHost[a.TargetHost]
		if !ok || p.Timestamp.IsZero() {
			continue
		}
		age := now.Sub(p.Timestamp)
		if age <= staleAfter {
			continue
		}
		incID := fmt.Sprintf("peer-silent-%s-%d", p.Host, bucket)
		c.mu.Lock()
		if c.watchdogSeen == nil {
			c.watchdogSeen = make(map[string]time.Time)
		}
		for k, seenAt := range c.watchdogSeen {
			if now.Sub(seenAt) > watchdogSeenMaxAge {
				delete(c.watchdogSeen, k)
			}
		}
		_, already := c.watchdogSeen[incID]
		if !already {
			c.watchdogSeen[incID] = now
		}
		c.mu.Unlock()
		if already {
			continue
		}
		detail := fmt.Sprintf("peer=%s hv=%s age_sec=%d", p.Host, p.Hypervisor, int(age.Seconds()))
		if corr, ok := fleet.DetectCorrelatedAnomaly(p.Host, p.Hypervisor, peers, now, 3); ok {
			detail += fmt.Sprintf(" correlated_hv_outage=%d", len(corr.Affected))
		}
		out = append(out, protocol.AuditEvent{
			Event:      "peer_silent",
			IncidentID: incID,
			Host:       c.cfg.Host,
			Action:     "watchdog",
			Result:     "alert",
			Detail:     detail,
		})
	}
	return out
}
