package node

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

var auditMark = protocol.AuditEvent{Event: "mark"}

// fixedAnswer is an executor that always says the same.
type fixedAnswer struct {
	resp  executor.Response
	err   error
	calls int
}

func (f *fixedAnswer) Call(context.Context, executor.Request) (executor.Response, error) {
	f.calls++
	return f.resp, f.err
}

// Without an executor, or if it refuses, the node changes nothing and starts no repair session. It tells so once.
func TestNoHandsNoChange(t *testing.T) {
	for event, answer := range map[string]*fixedAnswer{
		"executor_unavailable": {err: errors.New("connection refused")},
		"restart_refused":      {resp: executor.Response{Status: "denied", Reason: "allowlist"}},
		"paused_skip":          {resp: executor.Response{Status: "denied", Reason: executor.DeniedPaused}},
	} {
		sys := &stubSys{state: "failed"}
		c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
		c = New(c.cfg, nc, sys, answer)
		dir := t.TempDir()
		t.Setenv("OPENROUTER_API_KEY", "test")
		c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: "/bin/false", AgentHome: dir, FallbackProvider: "openrouter", FallbackModel: "m"}, nil)
		c.Tick(context.Background())
		c.Tick(context.Background())
		waitAudit(t, audits, event)
		c.audit(auditMark)
		n := 0
		for a := range audits {
			if a.Event == auditMark.Event {
				break
			}
			if a.Event == event {
				n++
			} else if strings.HasPrefix(a.Event, "t2_") {
				t.Errorf("%s led to %s", event, a.Event)
			}
		}
		if want := map[bool]int{true: 1, false: 0}[event == "paused_skip"]; n != want {
			t.Errorf("%s: %d more reports, want %d", event, n, want)
		}
		if answer.calls != 2 || sys.state != "failed" || !c.brain.Allow("demo-db.service") {
			t.Errorf("%s: %d calls, unit %s", event, answer.calls, sys.state)
		}
	}
}

// One restart is one entry in the budget and one action in the journal.
func TestOneRestartCountsOnce(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, _, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.Tick(context.Background())
	incident := ""
	var got []protocol.AuditEvent
	for incident == "" || len(got) < 2 {
		select {
		case a := <-audits:
			if a.Event == "reflex_ok" {
				incident = a.IncidentID
			} else if a.Event == "action" {
				got = append(got, a)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("incident %q, actions %+v", incident, got)
		}
	}
	data, err := os.ReadFile(c.cfg.BudgetFile)
	if err != nil || strings.Count(string(data), ",") != 0 || !strings.Contains(string(data), `"restart/demo-db.service"`) {
		t.Fatalf("budget %s %v", data, err)
	}
	if len(got) != 2 || got[1].Result != journal.OK || got[0].Action != executor.OpRestartUnit || !strings.Contains(got[0].Purpose, "incident="+incident) {
		t.Fatalf("journal %+v", got)
	}
}

// The session holds the lease of the host. The executor must get it for the restart that follows.
func TestRestartAfterRepair(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	if err := c.budget.Spend(budget.Restart("demo-db.service", 0, 0)); err != nil { // cooling down, so the session comes first
		t.Fatal(err)
	}
	dir := t.TempDir()
	pi := filepath.Join(dir, "pi")
	line := `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"RESTART\nsummary"}]}}`
	if err := os.WriteFile(pi, []byte("#!/bin/sh\nprintf '%s\\n' '"+line+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENROUTER_API_KEY", "test")
	c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: pi, AgentHome: dir, FallbackProvider: "openrouter", FallbackModel: "m", TimeoutSec: 10}, nil)
	c.Tick(context.Background())
	waitAudit(t, audits, "t2_fixed")
	if sys.state != "active" {
		t.Fatal("not restarted after the repair")
	}
}
