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
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

type updatingSys struct {
	*stubSys
	calls   chan struct{}
	release chan struct{}
}

func (u updatingSys) Update(context.Context) error { u.calls <- struct{}{}; <-u.release; return nil }

// The node asks its executor for the update, keeps working meanwhile, and only does so when it may act.
func TestNodeUpdatesItsHost(t *testing.T) {
	if n := time.Now(); n.Hour() == 23 && n.Minute() >= 10 {
		t.Skip("no update starts at the end of the window")
	}
	for _, mode := range []authority.Mode{authority.Observe, authority.Enforce} {
		sys := &stubSys{state: "active"}
		c, _, _, _ := newDurabilityTestNode(t, sys, mode)
		dir := t.TempDir()
		scan := filepath.Join(dir, "scan")
		now := time.Now().Unix()
		text := fmt.Sprintf("patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required 0\n"+
			"patch_updates_pending 1\npatch_updates_held 0\npatch_package_update_available{package=\"a\",current=\"1\",available=\"2\",security=\"false\",held=\"false\"} 1\n", now)
		if err := os.WriteFile(scan, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		u := updatingSys{sys, make(chan struct{}, 9), make(chan struct{})}
		x := startUpdater(t, c.cfg, u)
		c.hands = executor.Hands{Host: c.cfg.Host, Caller: x}
		c.care = selfcare.New(selfcare.Config{ScanFile: scan, StateFile: filepath.Join(dir, "care"), WindowStart: "00:00", WindowEnd: "23:54", Act: true}, nil)
		c.cfg.Units, c.cfg.Dependencies = nil, nil
		c.Tick(context.Background())
		select {
		case <-u.calls:
			if mode != authority.Enforce {
				t.Fatal("a node that observes has updated its host")
			}
		case <-time.After(2 * time.Second):
			if mode == authority.Enforce {
				t.Fatal("no update: " + c.care.Text())
			}
			continue
		}
		c.Tick(context.Background()) // not blocked
		if !strings.Contains(c.care.Metrics("serve"), `result="running"} 1`) {
			t.Error(c.care.Metrics("serve"))
		}
		close(u.release)
		for end := time.Now().Add(5 * time.Second); !strings.Contains(c.care.Metrics("serve"), `result="checking"} 1`); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(c.care.Metrics("serve"))
			}
		}
	}
}

func startUpdater(t *testing.T, cfg Config, u updatingSys) executor.Caller {
	return exectest.Start(t, executor.Config{Host: cfg.Host, Hypervisor: cfg.Hypervisor, BudgetFile: filepath.Join(t.TempDir(), "budgets.json"),
		SelfUpdate: &executor.UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54"}}, testExec, u, nil)
}

type restartingSys struct {
	*stubSys
	asked  chan struct{}
	failed []string
}

func (r restartingSys) RestartHost(context.Context) error             { r.asked <- struct{}{}; return nil }
func (r restartingSys) FailedUnits(context.Context) ([]string, error) { return r.failed, nil }

// A node whose host only needs a restart asks its executor for one, through the real socket and the real mesh. It tries
// again after a refusal.
func TestNodeRestartsItsHost(t *testing.T) {
	if n := time.Now(); n.Hour() == 23 && n.Minute() >= 10 {
		t.Skip("no update starts at the end of the window")
	}
	for _, mode := range []authority.Mode{authority.Observe, authority.Enforce} {
		sys := restartingSys{&stubSys{state: "active"}, make(chan struct{}, 9), []string{"old.service"}}
		c, _, _, _ := newDurabilityTestNode(t, sys.stubSys, mode)
		c.sys = sys
		dir := t.TempDir()
		scan := filepath.Join(dir, "scan")
		write := func(reboot int) {
			text := fmt.Sprintf("patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required %d\n"+
				"patch_updates_pending 0\npatch_updates_held 0\n", time.Now().Unix(), reboot)
			if err := os.WriteFile(scan, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(1)
		execScan := filepath.Join(dir, "none") // the executor reads its own, and refuses without it
		x := exectest.Start(t, executor.Config{Host: c.cfg.Host, Hypervisor: c.cfg.Hypervisor, BudgetFile: filepath.Join(t.TempDir(), "budgets.json"),
			SelfUpdate: &executor.UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54", Restart: true, ScanFile: execScan}}, testExec, sys, nil)
		c.hands = executor.Hands{Host: c.cfg.Host, Caller: x}
		c.care = selfcare.New(selfcare.Config{ScanFile: scan, StateFile: filepath.Join(dir, "care"), WindowStart: "00:00", WindowEnd: "23:54", Act: true, Restart: true, LookSec: 1}, nil)
		c.cfg.Units, c.cfg.Dependencies = nil, nil
		var asked bool
		most := 9 * time.Second
		if mode == authority.Observe {
			most = 3 * time.Second
		}
		for end := time.Now().Add(most); time.Now().Before(end) && !asked; time.Sleep(200 * time.Millisecond) {
			c.Tick(context.Background())
			if strings.Contains(c.care.Text(), "restarting") {
				// The first request has been refused after about two seconds. From now on there is a scan.
				if _, err := os.Stat(execScan); err != nil && time.Until(end) < 5*time.Second {
					if err := os.Link(scan, execScan); err != nil {
						t.Fatal(err)
					}
				}
			}
			select {
			case <-sys.asked:
				asked = true
			default:
			}
		}
		if asked != (mode == authority.Enforce) {
			t.Fatalf("mode %s: asked %v\n%s", mode, asked, c.care.Text())
		}
		if asked && !strings.Contains(c.care.Metrics("serve"), `result="restarting"} 1`) {
			t.Error(c.care.Metrics("serve"))
		}
	}
}
