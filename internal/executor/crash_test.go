package executor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// crashActuator ends the goroutine of the request at the restart, so nothing after it is recorded.
type crashActuator struct{ fakeActuator }

func (*crashActuator) Restart(context.Context, string) error { runtime.Goexit(); return nil }

type recordingMesh struct {
	fakeMesh
	records chan journal.Record
}

func (m *recordingMesh) PublishRecord(_ string, r journal.Record) error { m.records <- r; return nil }

// The executor crashes when it has written the file and has not restarted the unit. The file is right, so the node asks
// for nothing. The next executor must tell it, and must not restart the unit.
func TestCrashBetweenFileAndRestart(t *testing.T) {
	sock, err := os.MkdirTemp("/tmp", "rhizod-exec-") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sock) })
	dir, keys, uid := t.TempDir(), newTestKeys(t), uint32(os.Getuid())
	target := filepath.Join(dir, "db.conf")
	cfg := Config{Host: "node1", SocketPath: filepath.Join(sock, "exec.sock"), AllowedUIDs: []uint32{uid}, BudgetFile: filepath.Join(dir, "budgets.json"),
		AllowFiles: []FilePolicy{{LocalPath: target, RepoPath: testRepoPath, RestartUnit: "demo-db.service"}}}
	mesh := &recordingMesh{fakeMesh{fakePause: &fakePause{}, fakeLeaseStore: newFakeLeaseStore(), connected: true}, make(chan journal.Record, 10)}
	open := func(act UnitActuator) *Server {
		t.Helper()
		s, err := Open(cfg, authority.New("execd", authority.Enforce), mesh, keys, act)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	content := []byte("A=2\n")
	sum := sha256.Sum256(content)
	first, crashed := open(&crashActuator{}), make(chan struct{})
	go func() {
		defer close(crashed)
		resp := first.Handle(context.Background(), PeerCred{UID: uid}, Request{SchemaVersion: SchemaVersion, ActionID: protocol.NewIncidentID(), IncidentID: protocol.NewIncidentID(),
			Operation: OpApplyManagedFile, ResourceID: "host:node1/file:" + target, Params: Params{LocalPath: target, ContentB64: base64.StdEncoding.EncodeToString(content),
				ExpectedSHA256: hex.EncodeToString(sum[:]), ApprovalBundle: (&harness{keys: keys}).approve(t, content)}})
		t.Errorf("no crash: %+v", resp)
	}()
	<-crashed
	if got, _ := os.ReadFile(target); string(got) != string(content) {
		t.Fatalf("the file has %q", got)
	}

	act := &fakeActuator{}
	next := open(act)
	if m := next.Metrics(); !strings.Contains(m, `rhizod_actions_open{role="execd"} 1`) {
		t.Error(m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- next.Run(ctx) }()
	var last journal.Record
	for last.Result != journal.Settled {
		select {
		case last = <-mesh.records:
		case <-time.After(10 * time.Second):
			t.Fatalf("nothing told, last record %+v", last)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if last.Op != OpApplyManagedFile || last.Target != "demo-db.service" || last.Detail != "active; the unit may still run with the old file" || !strings.Contains(last.Purpose, " file="+target+" ") {
		t.Errorf("%+v", last)
	}
	if m := next.Metrics(); !strings.Contains(m, `rhizod_actions_broken_off{role="execd"} 1`) || !strings.Contains(m, `rhizod_actions_open{role="execd"} 0`) {
		t.Error(m)
	}
	if len(act.restarts) != 0 {
		t.Error("the unit was restarted")
	}
}

// Only the change of a file leaves this doubt, and only when the unit has settled.
func TestSettledNamesTheOldFile(t *testing.T) {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	for op, want := range map[string]string{OpApplyManagedFile: "active" + oldFile, "converge": "active" + oldFile, OpRestartUnit: "active"} {
		if got, err := h.srv.Settled(context.Background(), lease.Work{Op: op, Target: "demo-db.service"}); err != nil || got != want {
			t.Errorf("%s: %q %v", op, got, err)
		}
	}
	h.srv.deps.Actuator = unsettledActuator{}
	if got, err := h.srv.Settled(context.Background(), lease.Work{Op: OpApplyManagedFile, Target: "demo-db.service"}); err == nil {
		t.Errorf("settled: %q", got)
	}
}

type unsettledActuator struct{ UnitActuator }

func (unsettledActuator) Settled(context.Context, string) (string, error) {
	return "", errors.New("a job is running")
}
