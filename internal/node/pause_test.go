package node

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

func waitAudit(t *testing.T, audits <-chan protocol.AuditEvent, event string) protocol.AuditEvent {
	t.Helper()
	for end := time.After(20 * time.Second); ; {
		select {
		case a := <-audits:
			if a.Event == event {
				return a
			}
		case <-end:
			t.Fatalf("no audit event %s", event)
		}
	}
}

// The node checks the switch at the start of a round. A pause that comes later in the round must count too.
func TestPauseBeforeRestart(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Units = []UnitConfig{{Name: "app.service", DependsOn: []string{"db"}}}
	c.cfg.LookaroundSec = 2
	time.AfterFunc(700*time.Millisecond, func() {
		if err := testSwitch.Pause(nc, "node1"); err != nil {
			t.Error(err)
		}
	})
	c.Tick(context.Background())
	if s, _ := sys.IsActive(context.Background(), ""); s != "failed" {
		t.Fatal("restarted after the pause")
	}
	if a := waitAudit(t, audits, "paused_skip"); !strings.Contains(a.Detail, "paused") {
		t.Fatal(a)
	}
}

// A repair session that runs when the pause comes is ended, with everything it has started.
func TestPauseBreaksOffRepair(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Units = []UnitConfig{{Name: "app.service"}}
	if err := c.budget.Spend(budget.Charge{Key: "restart/app.service"}); err != nil { // still cooling down, so the round goes on to the repair session
		t.Fatal(err)
	}
	dir := t.TempDir()
	pi := filepath.Join(dir, "pi")
	script := fmt.Sprintf("#!/bin/sh\ntouch %s/started\n(sleep 9; touch %s/late) &\nsleep 60\n", dir, dir)
	if err := os.WriteFile(pi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENROUTER_API_KEY", "test")
	c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: pi, AgentHome: dir, FallbackProvider: "openrouter", FallbackModel: "m", TimeoutSec: 50}, nil)
	start := time.Now()
	go func() {
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(dir + "/started"); err == nil {
				if err := testSwitch.Pause(nc, control.All); err != nil {
					t.Error(err)
				}
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Error("session did not start")
	}()
	c.Tick(context.Background())
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("the session ran for %s", d)
	}
	if a := waitAudit(t, audits, "t2_failed"); !strings.Contains(a.Detail, "paused") {
		t.Error(a)
	}
	time.Sleep(time.Until(start.Add(11 * time.Second)))
	if _, err := os.Stat(dir + "/late"); err == nil {
		t.Error("a command of the session went on after the pause")
	}
	if s, _ := sys.IsActive(context.Background(), ""); s != "failed" {
		t.Error("restarted after the pause")
	}
}
