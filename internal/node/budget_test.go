package node

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// brokenSys never gets its unit to run. Each restart notes what the budget file held at that moment.
type brokenSys struct {
	file string
	seen []int
}

func (s *brokenSys) IsActive(context.Context, string) (string, error) { return "failed", nil }
func (s *brokenSys) Restart(context.Context, string) error {
	data, _ := os.ReadFile(s.file)
	n := 0
	if strings.Contains(string(data), "restart/") {
		n = strings.Count(string(data), ",") + 1
	}
	s.seen = append(s.seen, n)
	return nil
}

// rhizod is restarted after each restart of the unit, as in a crash loop.
func TestLimitSurvivesRestart(t *testing.T) {
	c, nc, _, _ := newDurabilityTestNode(t, &stubSys{state: "failed"}, authority.Enforce)
	cfg := c.cfg
	cfg.Units = []UnitConfig{{Name: "app.service"}}
	cfg.MaxPerHour, cfg.VerifyWaitSec, cfg.CooldownSec = 3, 1, 1 // checking takes longer than the cooldown
	sys := &brokenSys{file: cfg.BudgetFile}
	exec := hands(t, cfg, sys)
	for i := 0; i < 6; i++ {
		c = New(cfg, nc, sys, exec)
		c.Tick(context.Background())
	}
	if len(sys.seen) != 3 {
		t.Fatalf("%d restarts, limit 3", len(sys.seen))
	}
	for i, n := range sys.seen {
		if n != i+1 {
			t.Errorf("restart %d ran before it was counted (%d in the file)", i+1, n)
		}
	}
	// A node that finds a damaged file watches and does not act.
	if err := os.WriteFile(cfg.BudgetFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c = New(cfg, nc, sys, exec)
	c.Tick(context.Background())
	if len(sys.seen) != 3 || !strings.Contains(c.budget.Metrics("serve"), `rhizod_budget_usable{role="serve"} 0`) {
		t.Error("restarted, or did not report the damaged budget", len(sys.seen))
	}

	// The restart after a repair is not refused, but counts.
	if err := os.Remove(cfg.BudgetFile); err != nil {
		t.Fatal(err)
	}
	c.Tick(context.Background())
	if len(sys.seen) != 3 {
		t.Error("the executor forgot its restarts with the file")
	}
	for i := 0; i < 4; i++ {
		_ = c.reflex.RestartAndVerify(context.Background(), "app.service", protocol.NewIncidentID(), "", 0, true)
	}
	if len(sys.seen) != 3+2 {
		t.Errorf("%d restarts, want 3 and 2 after repairs", len(sys.seen))
	}
	if ok, _ := c.reflex.Allow("app.service"); ok {
		t.Error("restarts after repairs do not count")
	}
}
