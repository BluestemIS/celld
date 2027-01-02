package fleet

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// RegressionFinding records an unsettled bad update reported by a host.
type RegressionFinding struct {
	Host     string   `json:"host"`
	Kernel   string   `json:"kernel,omitempty"`
	Packages []string `json:"packages,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// SynthesisReport correlates fleet-wide heartbeats, same-hypervisor outages, and
// unsettled package regressions into one consolidated diagnostic view.
type SynthesisReport struct {
	GeneratedAt    time.Time           `json:"generated_at"`
	Scope          string              `json:"scope"` // healthy | isolated_host | hypervisor_wide | package_regression
	PeersTotal     int                 `json:"peers_total"`
	UnhealthyHosts []string            `json:"unhealthy_hosts,omitempty"`
	SafeIsland     []string            `json:"safe_island_hosts,omitempty"`
	PausedHosts    []string            `json:"paused_hosts,omitempty"`
	Correlated     []CorrelatedReport  `json:"correlated_anomalies,omitempty"`
	Regressions    []RegressionFinding `json:"regressions,omitempty"`
	Hypothesis     string              `json:"hypothesis"`
	Recommendation string              `json:"recommendation"`
}

// Synthesize produces a single cross-host root-cause synthesis from fresh peer heartbeats.
func Synthesize(peers []protocol.Heartbeat, now time.Time, minUnhealthy int) SynthesisReport {
	rep := SynthesisReport{
		GeneratedAt: now,
		Scope:       "healthy",
		PeersTotal:  len(peers),
	}

	hvs := make(map[string]bool)
	for _, p := range peers {
		if p.Host == "" {
			continue
		}
		if !p.Timestamp.IsZero() && now.Sub(p.Timestamp) > defaultPeerFresh {
			continue
		}
		if p.Hypervisor != "" && p.Hypervisor != "baremetal" {
			hvs[p.Hypervisor] = true
		}
		if !p.Healthy {
			rep.UnhealthyHosts = append(rep.UnhealthyHosts, p.Host)
		}
		if p.SafeIsland {
			rep.SafeIsland = append(rep.SafeIsland, p.Host)
		}
		if p.Paused {
			rep.PausedHosts = append(rep.PausedHosts, p.Host)
		}
		if p.Machine != nil && p.Machine.Bad != nil {
			rep.Regressions = append(rep.Regressions, RegressionFinding{
				Host:     p.Host,
				Kernel:   p.Machine.Bad.Kernel,
				Packages: slices.Clone(p.Machine.Bad.Packages),
				Detail:   p.Machine.Bad.Detail,
			})
		}
	}

	slices.Sort(rep.UnhealthyHosts)
	slices.Sort(rep.SafeIsland)
	slices.Sort(rep.PausedHosts)

	hvList := make([]string, 0, len(hvs))
	for hv := range hvs {
		hvList = append(hvList, hv)
	}
	slices.Sort(hvList)
	for _, hv := range hvList {
		if corr, ok := DetectCorrelatedAnomaly("", hv, peers, now, minUnhealthy); ok {
			rep.Correlated = append(rep.Correlated, corr)
		}
	}

	switch {
	case len(rep.Correlated) > 0:
		rep.Scope = "hypervisor_wide"
		rep.Hypothesis = fmt.Sprintf("Simultaneous multi-guest outage on %d hypervisor(s) (likely shared host, storage, or network issue).", len(rep.Correlated))
		rep.Recommendation = "Suppress sibling cascade restarts and inspect the affected hypervisor Warden/host health before acting on individual guests."
	case len(rep.Regressions) > 0:
		rep.Scope = "package_regression"
		rep.Hypothesis = fmt.Sprintf("%d host(s) report an unsettled bad update or kernel regression.", len(rep.Regressions))
		rep.Recommendation = "Hold matching pending updates across the fleet until the regression is settled or rolled back."
	case len(rep.UnhealthyHosts) > 0 || len(rep.SafeIsland) > 0:
		rep.Scope = "isolated_host"
		rep.Hypothesis = fmt.Sprintf("%d unhealthy host(s) and %d safe-island host(s) without a shared hypervisor or package pattern.", len(rep.UnhealthyHosts), len(rep.SafeIsland))
		rep.Recommendation = "Investigate each affected host independently via local logs and T2 diagnostics."
	default:
		rep.Scope = "healthy"
		rep.Hypothesis = "All fresh peers report healthy with no correlated outages or unsettled regressions."
		rep.Recommendation = "No action required."
	}

	return rep
}

// Text renders a human-readable cross-host incident synthesis.
func (r SynthesisReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Fleet Synthesis: scope=%s (peers=%d)\n", r.Scope, r.PeersTotal)
	fmt.Fprintf(&b, "Hypothesis: %s\n", r.Hypothesis)
	fmt.Fprintf(&b, "Recommendation: %s\n", r.Recommendation)
	if len(r.Correlated) > 0 {
		b.WriteString("\nCorrelated Hypervisor Outages:\n")
		for _, c := range r.Correlated {
			fmt.Fprintf(&b, "  - %s: %v\n", c.Hypervisor, c.Affected)
		}
	}
	if len(r.Regressions) > 0 {
		b.WriteString("\nUnsettled Regressions:\n")
		for _, rg := range r.Regressions {
			fmt.Fprintf(&b, "  - %s: kernel=%q pkgs=%v %s\n", rg.Host, rg.Kernel, rg.Packages, rg.Detail)
		}
	}
	if len(r.UnhealthyHosts) > 0 {
		fmt.Fprintf(&b, "\nUnhealthy Hosts: %v\n", r.UnhealthyHosts)
	}
	if len(r.SafeIsland) > 0 {
		fmt.Fprintf(&b, "Safe-Island Hosts: %v\n", r.SafeIsland)
	}
	return b.String()
}
