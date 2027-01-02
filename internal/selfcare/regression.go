package selfcare

import (
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// FleetBad checks all fresh heartbeats across the entire fleet (not just the host's own group)
// for any unsettled bad package update matching one of updates.
// It returns (peerHost, match) when a fleet-wide regression match is found.
func FleetBad(updates []Package, peers []protocol.Heartbeat, selfHost string, now time.Time) (peerHost, match string, ok bool) {
	if len(updates) == 0 || len(peers) == 0 {
		return "", "", false
	}
	for _, h := range peers {
		if h.Host == "" || h.Host == selfHost || h.Machine == nil || h.Machine.Bad == nil {
			continue
		}
		if !h.Timestamp.IsZero() && now.Sub(h.Timestamp) > peerStale {
			continue
		}
		if m := alsoBad(updates, h.Machine); m != "" {
			return h.Host, m, true
		}
	}
	return "", "", false
}

// MatchTarget reports whether any package in updates matches "name version" in target.Packages.
func MatchTarget(updates []Package, target *protocol.Target) string {
	if target == nil || len(target.Packages) == 0 || len(updates) == 0 {
		return ""
	}
	for _, u := range updates {
		want := u.Name + " " + u.To
		if slices.ContainsFunc(target.Packages, func(p string) bool { return strings.TrimSpace(p) == want }) {
			return want
		}
	}
	return ""
}
