package warden_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
)

// realIncus works on one instance only, writes down what it does, and ends the process at one point.
type realIncus struct {
	warden.IncusRunner
	only, log, crashAt string
}

func (r realIncus) do(op, instance string, fn func() error) error {
	if instance != r.only {
		panic("wrong instance " + instance)
	}
	if r.crashAt == op+" before" {
		os.Exit(9)
	}
	f, err := os.OpenFile(r.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprint(f, op, " ")
	f.Close()
	if r.crashAt == op+" during" {
		go func() { _ = fn() }()
		time.Sleep(60 * time.Millisecond)
		os.Exit(9)
	}
	err = fn()
	if r.crashAt == op+" after" {
		os.Exit(9)
	}
	return err
}
func (r realIncus) CreateSnapshot(c context.Context, i, n string) error {
	return r.do("snapshot", i, func() error { return r.IncusRunner.CreateSnapshot(c, i, n) })
}
func (r realIncus) StopInstance(c context.Context, i string) error {
	return r.do("stop", i, func() error { return r.IncusRunner.StopInstance(c, i) })
}
func (r realIncus) RestoreSnapshot(c context.Context, i, n string) error {
	return r.do("restore", i, func() error { return r.IncusRunner.RestoreSnapshot(c, i, n) })
}
func (r realIncus) StartInstance(c context.Context, i string) error {
	return r.do("start", i, func() error { return r.IncusRunner.StartInstance(c, i) })
}
func (r realIncus) DeleteSnapshot(c context.Context, i, n string) error {
	return r.do("prune", i, func() error { return r.IncusRunner.DeleteSnapshot(c, i, n) })
}
func (r realIncus) RestartInstance(context.Context, string) error { panic("not part of this test") }

// TestRealIncus needs a disposable, running container, whose name it gets in RHIZOD_TEST_INCUS. The mesh is its own.
//
//	go test -c -o warden.test ./internal/warden && sudo RHIZOD_TEST_INCUS=rhizod-test ./warden.test -test.v -test.run '^TestRealIncus$'
func TestRealIncus(t *testing.T) {
	guest := os.Getenv("RHIZOD_TEST_INCUS")
	if guest == "" {
		t.Skip("RHIZOD_TEST_INCUS is not set")
	}
	incus := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("incus", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("incus %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	running := func() bool {
		out, _ := exec.Command("incus", "list", "^"+guest+"$", "-f", "csv", "-c", "s").Output()
		return strings.TrimSpace(string(out)) == "RUNNING"
	}
	if incus("config", "get", guest, "user.rhizod-disposable") != "true" {
		t.Fatal(guest, "is not marked as disposable")
	}
	for i, c := range []struct {
		at       string
		healthy  bool
		newer    bool
		state    string
		why      string
		log      string
		runs     bool
		contents string // of the guest at the end
	}{
		{"", true, false, "closed", "no rollback", "snapshot ", true, "new"},
		{"", false, false, "closed", "after the rollback", "snapshot stop restore start ", true, "old"},
		{"", false, true, warden.Frozen, "is newer", "snapshot ", true, "new"},
		{"snapshot during", false, false, "closed", "changed nothing", "snapshot ", true, ""},
		{"stop during", false, false, "closed", "after the rollback", "snapshot stop stop restore start ", true, "old"},
		{"stop after", false, false, "closed", "after the rollback", "snapshot stop stop restore start ", true, "old"},
		{"restore during", false, false, warden.Frozen, "during the restore", "snapshot stop restore ", false, ""},
		{"start before", false, false, "closed", "after the rollback", "snapshot stop restore start ", true, "old"},
		{"start during", false, false, "closed", "after the rollback", "snapshot stop restore start ", true, "old"},
	} {
		t.Run(fmt.Sprintf("%d %s", i, c.at), func(t *testing.T) {
			for end := time.Now().Add(20 * time.Second); !running(); time.Sleep(200 * time.Millisecond) { // the one before can have left it in any state
				_ = exec.Command("incus", "start", guest).Run()
				if time.Now().After(end) {
					t.Fatal("does not start")
				}
			}
			incus("exec", guest, "--", "sh", "-c", "echo old > /root/contents; sync")
			env := setupTestEnv(t, []string{"broker", "hv2", guest})
			nc := env.connect(t, guest)
			ch := child{Host: "hv2", Guest: guest, Dir: t.TempDir(), URL: env.natsURL, Cert: env.certs["hv2"][0], Key: env.certs["hv2"][1],
				CA: env.caFile, Sign: env.privKeys["hv2"], Trust: env.trustFile, CrashAt: c.at, Real: true, Control: env.sw.Host()}
			run := func() *exec.Cmd {
				arg, _ := json.Marshal(ch)
				cmd := exec.Command(os.Args[0], "-test.run=^TestWardenProcess$")
				cmd.Env = append(os.Environ(), "RHIZOD_TEST_WARDEN="+string(arg))
				cmd.Stderr = os.Stderr
				_ = os.Remove(ch.Dir + "/warden.prom")
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
				for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					if data, _ := os.ReadFile(ch.Dir + "/warden.prom"); len(data) > 0 {
						return cmd
					}
				}
				t.Fatal("child does not start")
				return nil
			}
			dir := lease.DirFor(ch.Dir + "/budgets.json")
			p := run()
			stop, done := make(chan struct{}), make(chan struct{})
			go func() { // the node of the guest
				defer close(done)
				for {
					if running() {
						_ = nc.PublishHeartbeat(protocol.Heartbeat{Host: guest, Healthy: true})
					}
					select {
					case <-stop:
						return
					case <-time.After(400 * time.Millisecond):
					}
				}
			}()
			defer func() { close(stop); <-done }()
			publish(t, nc, env.seal(t, guest, envelope.SnapshotRequest, warden.SnapshotRequestSubject(guest), warden.SnapshotRequest{RequestID: "real-1",
				IncidentID: protocol.NewIncidentID(), Host: guest, Hypervisor: "hv2", Instance: guest, RollbackAfterSec: 4, Timestamp: time.Now().UTC()}))
			if c.at != "snapshot during" {
				until(t, dir, guest, warden.Armed, "")
				incus("exec", guest, "--", "sh", "-c", "echo new > /root/contents; sync") // the risky change
				if c.newer {
					incus("snapshot", "create", guest, "later")
				}
				if c.healthy {
					publish(t, nc, env.seal(t, guest, envelope.BootVerified, warden.BootVerifiedSubject(guest),
						warden.BootVerified{RequestID: "real-1", Host: guest, Hypervisor: "hv2", Instance: guest, Healthy: true, Timestamp: time.Now().UTC()}))
				}
			}
			if c.at != "" {
				if _ = p.Wait(); p.ProcessState.ExitCode() != 9 {
					t.Fatal("child ended with", p.ProcessState)
				}
				ch.CrashAt = ""
				p = run()
			}
			until(t, dir, guest, c.state, c.why)
			time.Sleep(2 * time.Second) // nothing more may happen
			if log, _ := os.ReadFile(ch.Dir + "/calls"); string(log) != c.log {
				t.Errorf("did %q, want %q", log, c.log)
			}
			if running() != c.runs {
				t.Errorf("runs: %v", running())
			}
			if c.contents != "" {
				if got := incus("exec", guest, "--", "cat", "/root/contents"); got != c.contents {
					t.Errorf("the guest has the %s contents, want %s", got, c.contents)
				}
			}
			if c.newer {
				incus("snapshot", "delete", guest, "later")
			}
		})
	}
}
