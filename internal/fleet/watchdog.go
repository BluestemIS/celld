package fleet

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// WatchdogAssignment describes one neighbor host that selfHost is deterministically
// responsible for probing externally via rendezvous hashing.
type WatchdogAssignment struct {
	TargetHost string              `json:"target_host"`
	Addresses  []string            `json:"addresses,omitempty"`
	Listeners  []protocol.Listener `json:"listeners,omitempty"`
}

// AssignWatchdogs uses SHA-256 Rendezvous Hashing (HRW) over all fresh peer heartbeats
// so every node independently picks the same k observers for each target without coordination.
// It returns the subset of targets for which selfHost is one of the top-k observers.
func AssignWatchdogs(selfHost string, peers []protocol.Heartbeat, now time.Time, k int) []WatchdogAssignment {
	if selfHost == "" || k <= 0 {
		return nil
	}
	// Deduplicate fresh hosts with non-loopback discovery info.
	live := make(map[string]protocol.Heartbeat)
	live[selfHost] = protocol.Heartbeat{Host: selfHost}
	for _, p := range peers {
		if p.Host == "" {
			continue
		}
		if !p.Timestamp.IsZero() && now.Sub(p.Timestamp) > defaultPeerFresh {
			continue
		}
		live[p.Host] = p
	}
	if len(live) <= 1 {
		return nil
	}

	hosts := make([]string, 0, len(live))
	for h := range live {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	var out []WatchdogAssignment
	for _, target := range hosts {
		if target == selfHost {
			continue
		}
		hb := live[target]
		if hb.Discovery == nil || (len(hb.Discovery.Addresses) == 0 && len(hb.Discovery.Listeners) == 0) {
			continue
		}
		type scored struct {
			observer string
			score    uint64
		}
		candidates := make([]scored, 0, len(hosts)-1)
		for _, obs := range hosts {
			if obs == target {
				continue
			}
			candidates = append(candidates, scored{observer: obs, score: hrwScore(target, obs)})
		}
		slices.SortFunc(candidates, func(a, b scored) int {
			if c := cmp.Compare(b.score, a.score); c != 0 {
				return c
			}
			return cmp.Compare(a.observer, b.observer)
		})
		limit := min(k, len(candidates))
		for i := 0; i < limit; i++ {
			if candidates[i].observer == selfHost {
				out = append(out, WatchdogAssignment{
					TargetHost: target,
					Addresses:  slices.Clone(hb.Discovery.Addresses),
					Listeners:  slices.Clone(hb.Discovery.Listeners),
				})
				break
			}
		}
	}
	return out
}

func hrwScore(target, observer string) uint64 {
	sum := sha256.Sum256([]byte(target + "\x00" + observer))
	return binary.BigEndian.Uint64(sum[:8])
}
