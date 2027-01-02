package authority

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
)

type Request struct{ Role, Operation, ResourceID string }
type Decision struct {
	Allowed bool
	Reason  string
}
type Authorizer interface{ Evaluate(Request) Decision }

// Roles come from command dispatch, never from a message or YAML.
var catalog = map[string][]string{
	"serve":        {"restart", "reload_unit", "update_packages", "restart_host", "clean_ephemeral", "investigate", "memory", "inhibit", "propose", "converge"},
	"reviewer":     {"review"},
	"ai":           {"investigate"},
	"steward":      {"review_request", "commit", "state"},
	"warden":       {"lease", "restart_oci", "stop_replica", "snapshot", "prune", "grant", "restore", "start", "update_packages", "restart_host"},
	"ambassador":   {"notify"},
	"perimeter":    {},
	"dashboard":    {},
	"recall":       {},
	"kb":           {"memory"},
	"propose":      {"propose"},
	"converge":     {"converge"},
	"snapshot-req": {"request", "verify"},
	"execd":        {"restart_unit", "reload_unit", "apply_managed_file", "update_packages", "restart_host", "clean_ephemeral", "lease"},
}

// Gate binds a closed set of effects to an immutable role and mode.
// Allow never replaces the operation-specific checks at the caller.
type Gate struct {
	role   string
	mode   Mode
	mu     sync.Mutex
	counts map[counter]uint64
}
type counter struct{ op, result, reason string }

func New(role string, mode Mode) *Gate {
	if _, ok := catalog[role]; !ok {
		role = "unknown"
	}
	return &Gate{role: role, mode: mode, counts: make(map[counter]uint64)}
}

func (g *Gate) Mode() Mode {
	if g != nil && g.role != "unknown" {
		switch g.mode {
		case Observe, Shadow, Enforce:
			return g.mode
		}
	}
	return Disabled
}

func (g *Gate) Evaluate(r Request) Decision {
	if g == nil || g.counts == nil {
		return Decision{Reason: "uninitialized"}
	}
	op := "unknown"
	if g.role == r.Role {
		for _, allowed := range catalog[g.role] {
			if r.Operation == allowed {
				op = allowed
				break
			}
		}
	}
	d := Decision{}
	switch {
	case op == "unknown":
		d.Reason = "unknown"
	case strings.TrimSpace(r.ResourceID) == "":
		d.Reason = "resource"
	case g.Mode() != Enforce:
		d.Reason = "mode"
	default:
		d = Decision{true, "allowed"}
	}
	result := "allowed"
	if !d.Allowed {
		result = "denied"
		// Resource identifiers may contain sensitive data. Keep labels and log fields bounded.
		log.Printf("authority role=%s operation=%s mode=%s result=denied reason=%s", g.role, op, g.Mode(), d.Reason)
	}
	g.mu.Lock()
	g.counts[counter{op, result, d.Reason}]++
	g.mu.Unlock()
	return d
}

func (g *Gate) Allow(operation, resource string) bool {
	if g == nil {
		return false
	}
	return g.Evaluate(Request{g.role, operation, resource}).Allowed
}

// Role is a label for metrics that several services of one host have. Two files with the same series break the scrape of
// the whole host.
func (g *Gate) Role() string {
	if g == nil {
		return "unknown"
	}
	return g.role
}

func (g *Gate) Metrics() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var lines []string
	for _, mode := range Modes() {
		v := 0
		if mode == g.Mode() {
			v = 1
		}
		lines = append(lines, fmt.Sprintf("rhizod_authority_mode{role=%q,mode=%q} %d\n", g.role, mode, v))
	}
	totals := map[[2]string]uint64{}
	for k, n := range g.counts {
		totals[[2]string{k.op, k.result}] += n
		if k.result == "denied" {
			lines = append(lines, fmt.Sprintf("rhizod_authority_denials_total{role=%q,operation=%q,reason=%q} %d\n", g.role, k.op, k.reason, n))
		}
	}
	for k, n := range totals {
		lines = append(lines, fmt.Sprintf("rhizod_authority_decisions_total{role=%q,operation=%q,result=%q} %d\n", g.role, k[0], k[1], n))
	}
	sort.Strings(lines)
	return strings.Join(lines, "")
}
