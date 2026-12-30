package node

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// A session that the budget did not let start is in the audit log, once for each reason.
func TestSkippedSessionIsReported(t *testing.T) {
	c, nc, _, audits := newDurabilityTestNode(t, &stubSys{state: "failed"}, authority.Enforce)
	t.Setenv("OPENROUTER_API_KEY", "test")
	dir, err := os.MkdirTemp("/tmp", "rhizod-ai-") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	pi, file := filepath.Join(dir, "pi"), filepath.Join(dir, "service")
	if err := os.WriteFile(pi, []byte("#!/bin/sh\ntouch "+dir+"/ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ledger := budget.Open(file)
	svc := brain.Service{Allowed: []uint32{uint32(os.Getuid())}, Runner: brain.New(brain.Config{Gate: authority.New("ai", authority.Enforce), Budget: ledger, PiBin: pi, AgentHome: dir, FallbackModel: "m", MaxPerDay: 1}, nil)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Serve(ctx, filepath.Join(dir, "s")) }()
	defer func() { cancel(); <-done }()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if fi, err := os.Stat(filepath.Join(dir, "s")); err == nil && fi.Mode().Perm() == 0o660 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the service did not start")
		}
	}
	u := UnitConfig{Name: "app.service"}
	// investigate starts sessions for one incident, each time with a new count of the node itself.
	investigate := func(times int) {
		for i := 0; i < times; i++ {
			c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: budget.Open(filepath.Join(t.TempDir(), "node")), Socket: filepath.Join(dir, "s")}, nil)
			c.runBrainEscalation(context.Background(), u, protocol.NewIncidentID(), "failed")
		}
		_ = nc.Conn().Flush()
	}
	only := func(event, result, detail string) {
		t.Helper()
		if a := waitAudit(t, audits, event); a.Result != result || !strings.Contains(a.Detail, detail) || a.Unit != u.Name {
			t.Errorf("%+v", a)
		}
		select {
		case a := <-audits:
			t.Errorf("one more event: %+v", a)
		case <-time.After(300 * time.Millisecond):
		}
	}
	if err := ledger.Spend(budget.Charge{Key: "repair"}); err != nil {
		t.Fatal(err)
	}
	investigate(3)
	only("t2_skipped", "skipped", "limit (1 in")

	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	investigate(3)
	only("t2_failed", "error", "AI service: budget cannot be counted")

	// The node cannot count either.
	c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: budget.Open(file), Socket: filepath.Join(dir, "s")}, nil)
	c.runBrainEscalation(context.Background(), u, protocol.NewIncidentID(), "failed")
	only("t2_failed", "error", "damaged")

	// The next incident is told again.
	c.handleHealthy(context.Background(), u)
	investigate(1)
	only("t2_failed", "error", "AI service")
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("a session ran")
	}
}
