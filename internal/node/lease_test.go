package node

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// take takes the lease of the host of c, as the executor does.
func take(t *testing.T, c *Node) *lease.Lease {
	t.Helper()
	l, err := lease.NewManager(testExec, lease.Config{Owner: "node1", Dir: lease.DirFor(c.cfg.BudgetFile)}).Host("node1", "hv1").Acquire(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Release)
	return l
}

// Nothing is restarted while the hypervisor or the converger works on the host, or while old work is unsettled.
func TestRestartNeedsTheHost(t *testing.T) {
	ctx := context.Background()
	sys := &stubSys{state: "failed"}
	c, _, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	hyper := lease.NewManager(testExec, lease.Config{Owner: "hv1", Dir: t.TempDir()}).Instance("hv1", "node1")

	l, err := hyper.Acquire(ctx, "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	c.Tick(ctx)
	waitAudit(t, audits, "lease_busy")
	l.Release()

	own := take(t, c)
	c.Tick(ctx)
	waitAudit(t, audits, "lease_busy")
	broken, cancel := context.WithCancel(ctx)
	_ = own.Act(broken, "restart", "demo-db.service", nil, func(context.Context) error { cancel(); return nil })
	own.Release()
	sys.unsettled = errors.New("job is running")
	c.Tick(ctx)
	waitAudit(t, audits, "work_unsettled")
	if sys.state != "failed" {
		t.Fatal("restarted")
	}
	if ok, why := c.reflex.Allow("demo-db.service"); !ok {
		t.Fatal("a refused restart was counted: ", why)
	}
	sys.unsettled = nil
	c.Tick(ctx)
	waitAudit(t, audits, "reflex_ok")
}

func TestLeaseConflictFromTheBrokers(t *testing.T) {
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Enforce)
	take(t, c)
	for _, rev := range []uint64{0, 1 << 40} {
		if _, err := testExec.WriteLease("host.node1", []byte("{}"), rev); !errors.Is(err, lease.ErrConflict) {
			t.Fatalf("revision %d: %v", rev, err)
		}
	}
}

// The cleanup of an old incident leaves the inhibition of a later one alone.
func TestLateClear(t *testing.T) {
	_, nc, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Enforce)
	set := func(id string) {
		t.Helper()
		if err := nc.SetInhibit(protocol.Inhibit{IncidentID: id, Upstream: "db:1", OwnerHost: "node1", TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	set("old")
	set("new")
	if err := nc.ClearInhibit("db:1", "node1", "old"); err != nil {
		t.Fatal(err)
	}
	if inh, ok, err := nc.ActiveInhibit("db:1"); err != nil || !ok || inh.IncidentID != "new" {
		t.Fatal("removed", inh, ok, err)
	}
	if err := nc.ClearInhibit("db:1", "node1", "new"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := nc.ActiveInhibit("db:1"); ok {
		t.Fatal("still there")
	}
}

// The executor crashed after the restart and before it could write the result. The next one looks, records and
// repeats nothing. Until the unit has settled, it changes nothing else.
func TestCrashAfterRestart(t *testing.T) {
	ctx := context.Background()
	sys := &stubSys{state: "active"}
	c, _, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	restarts := 0
	func() {
		l := take(t, c)
		defer func() { _ = recover(); l.Release() }() // as if its term had passed
		_ = l.Act(ctx, "restart_unit", "demo-db.service", nil, func(context.Context) error { restarts++; panic("crash") })
	}()
	sys.unsettled = errors.New("still starting")
	next := hands(t, c.cfg, sys)
	err := executor.Hands{Host: "node1", Caller: next}.Restart(ctx, "demo-db.service", protocol.NewIncidentID(), false)
	var no *executor.Denied
	if !errors.As(err, &no) || no.Reason != executor.DeniedUnsettled && no.Reason != executor.DeniedLease {
		t.Fatal(err)
	}
	if m := next.Server.Metrics(); !strings.Contains(m, `rhizod_actions_open{role="execd"} 1`) {
		t.Fatal(m)
	}
	sys.unsettled = nil
	last := hands(t, c.cfg, sys)
	var got []string
	for len(got) < 2 {
		if a := waitAudit(t, audits, "action"); a.Unit == "demo-db.service" && a.ActionID != "" {
			got = append(got, a.Result+":"+a.Detail)
		}
	}
	if got[0] != "started:" || got[1] != "settled:active" || restarts != 1 {
		t.Fatal(got, restarts)
	}
	// The record goes out before the action is closed, so that a crash in between loses nothing.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		m := last.Server.Metrics()
		if strings.Contains(m, `rhizod_actions_open{role="execd"} 0`) && strings.Contains(m, `rhizod_actions_broken_off{role="execd"} 1`) {
			break
		}
		if time.Now().After(end) {
			t.Fatal(m)
		}
	}
}
