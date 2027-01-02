package runway

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// ProactiveAction is an advisory, observe-only preventive action drafted from a
// confident runway forecast, expiring TLS cert, or baseline short-circuit unit.
type ProactiveAction struct {
	Kind           string  `json:"kind"`     // disk_exhaustion | inode_exhaustion | rss_leak | fd_leak | tls_expiry | short_circuit
	Target         string  `json:"target"`   // path, unit, or endpoint
	Severity       string  `json:"severity"` // critical | warning | info
	HoursLeft      float64 `json:"hours_left,omitempty"`
	QuietStartHour int     `json:"quiet_start_hour,omitempty"`
	Action         string  `json:"action"` // e.g. graceful_reload | investigate_disk | renew_cert | escalate_t2
	Reason         string  `json:"reason"`
	ObserveOnly    bool    `json:"observe_only"`
}

// DraftProactiveActions turns confident runway warnings, TLS certs expiring within
// 14 days, and repeated baseline short-circuit units into prioritized advisory actions.
// All actions are marked ObserveOnly: true and never bypass authority.Gate or execd.
func DraftProactiveActions(forecasts []Forecast, certs []CertStatus, shortCircuits []string, quietStartHour int) []ProactiveAction {
	var out []ProactiveAction

	for _, f := range forecasts {
		if !f.Warning || !f.Confident {
			continue
		}
		sev := "warning"
		if f.RunwayHours >= 0 && f.RunwayHours <= 24 {
			sev = "critical"
		}
		var kind, action, reason string
		switch f.Kind {
		case "disk_bytes":
			kind, action = "disk_exhaustion", "investigate_disk"
			reason = fmt.Sprintf("disk %s projected full in %.1fh (R²=%.2f)", f.Target, f.RunwayHours, f.R2)
		case "disk_inodes":
			kind, action = "inode_exhaustion", "investigate_inodes"
			reason = fmt.Sprintf("inodes on %s projected full in %.1fh (R²=%.2f)", f.Target, f.RunwayHours, f.R2)
		case "unit_rss":
			kind, action = "rss_leak", "graceful_reload"
			reason = fmt.Sprintf("RSS growth on %s projected limit in %.1fh (R²=%.2f); schedule reload in quiet window %02d:00", f.Target, f.RunwayHours, f.R2, quietStartHour)
		case "unit_fds":
			kind, action = "fd_leak", "graceful_reload"
			reason = fmt.Sprintf("FD growth on %s projected limit in %.1fh (R²=%.2f); schedule reload in quiet window %02d:00", f.Target, f.RunwayHours, f.R2, quietStartHour)
		default:
			continue
		}
		out = append(out, ProactiveAction{
			Kind:           kind,
			Target:         f.Target,
			Severity:       sev,
			HoursLeft:      f.RunwayHours,
			QuietStartHour: quietStartHour,
			Action:         action,
			Reason:         reason,
			ObserveOnly:    true,
		})
	}

	for _, c := range certs {
		if c.Error != "" || c.DaysLeft > 14 {
			continue
		}
		sev := "warning"
		if c.DaysLeft <= 7 {
			sev = "critical"
		}
		out = append(out, ProactiveAction{
			Kind:        "tls_expiry",
			Target:      c.Endpoint,
			Severity:    sev,
			HoursLeft:   max(0, c.DaysLeft*24),
			Action:      "renew_cert",
			Reason:      fmt.Sprintf("TLS certificate at %s expires in %.1fd", c.Endpoint, max(0, c.DaysLeft)),
			ObserveOnly: true,
		})
	}

	for _, u := range shortCircuits {
		if u == "" {
			continue
		}
		out = append(out, ProactiveAction{
			Kind:        "short_circuit",
			Target:      u,
			Severity:    "warning",
			Action:      "escalate_t2",
			Reason:      fmt.Sprintf("unit %s repeatedly relapsed after T1 restarts; draft T2 root-cause investigation", u),
			ObserveOnly: true,
		})
	}

	slices.SortFunc(out, func(a, b ProactiveAction) int {
		if c := cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)); c != 0 {
			return c
		}
		if a.HoursLeft > 0 && b.HoursLeft > 0 {
			if c := cmp.Compare(a.HoursLeft, b.HoursLeft); c != 0 {
				return c
			}
		}
		return cmp.Compare(a.Target, b.Target)
	})
	return out
}

// FormatProactiveYAML renders advisory proactive actions as observe-only YAML drafts.
func FormatProactiveYAML(actions []ProactiveAction) string {
	if len(actions) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Proactive runway & reliability action drafts (observe-only):\n")
	b.WriteString("proactive_actions:\n")
	for _, a := range actions {
		fmt.Fprintf(&b, "  # severity=%s reason=%s\n", a.Severity, a.Reason)
		fmt.Fprintf(&b, "  - kind: %q\n", a.Kind)
		fmt.Fprintf(&b, "    target: %q\n", a.Target)
		fmt.Fprintf(&b, "    action: %q\n", a.Action)
		b.WriteString("    observe: true\n")
	}
	return b.String()
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 3
	case "warning":
		return 2
	default:
		return 1
	}
}
