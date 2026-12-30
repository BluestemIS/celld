package authority

import (
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	for role, ops := range catalog {
		for _, mode := range Modes() {
			g := New(role, mode)
			for _, op := range ops {
				if g.Allow(op, "fixture") != (mode == Enforce) || g.Allow(op, "") || g.Evaluate(Request{"other", op, "fixture"}).Allowed {
					t.Fatal(role, mode, op)
				}
			}
			if g.Allow("arbitrary", "fixture") || strings.Contains(g.Metrics(), "arbitrary") || !strings.Contains(g.Metrics(), "rhizod_authority_denials_total") {
				t.Fatal(g.Metrics())
			}
		}
	}
	for _, g := range []*Gate{nil, {}, New("unknown", Enforce), New("serve", "bad")} {
		if g.Allow("restart", "fixture") {
			t.Fatal("failed open")
		}
	}
}

func TestNoAuthority(t *testing.T) {
	var g *Gate
	if g.Evaluate(Request{}).Allowed || g.Metrics() != "" {
		t.Fatal("nil gate active")
	}
	for _, raw := range []string{"", "---", "[]", "<<: {authority: {mode: enforce}}", "authority: {mode: 1}"} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
