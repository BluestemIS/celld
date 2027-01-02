// Package fleet implements decentralized Pillar 4 emergent intelligence helpers:
// same-hypervisor correlated anomaly detection, rendezvous-hashed peer watchdogs,
// and immune maturation candidate discovery. All functions are pure and stateless.
package fleet

import (
	"slices"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

const defaultPeerFresh = 2 * time.Minute

// CorrelatedReport describes a simultaneous multi-guest anomaly on one hypervisor.
type CorrelatedReport struct {
	Hypervisor string   `json:"hypervisor"`
	Affected   []string `json:"affected"`
}

// DetectCorrelatedAnomaly checks whether at least minUnhealthy guests on selfHV
// (including selfHost) are simultaneously unhealthy based on fresh peer heartbeats.
// When true, sibling nodes can suppress cascade restarts and signal the hypervisor Warden.
func DetectCorrelatedAnomaly(selfHost, selfHV string, peers []protocol.Heartbeat, now time.Time, minUnhealthy int) (CorrelatedReport, bool) {
	if selfHV == "" || selfHV == "baremetal" {
		return CorrelatedReport{}, false
	}
	if minUnhealthy <= 0 {
		minUnhealthy = 3
	}
	affected := make([]string, 0, minUnhealthy)
	if selfHost != "" {
		affected = append(affected, selfHost)
	}
	seen := map[string]bool{selfHost: true}
	for _, p := range peers {
		if p.Host == "" || seen[p.Host] || p.Hypervisor != selfHV {
			continue
		}
		if p.Host == selfHV {
			continue // hypervisor itself, not a sibling guest
		}
		if !p.Timestamp.IsZero() && now.Sub(p.Timestamp) > defaultPeerFresh {
			continue
		}
		if !p.Healthy {
			seen[p.Host] = true
			affected = append(affected, p.Host)
		}
	}
	if len(affected) < minUnhealthy {
		return CorrelatedReport{}, false
	}
	slices.Sort(affected)
	return CorrelatedReport{Hypervisor: selfHV, Affected: affected}, true
}
