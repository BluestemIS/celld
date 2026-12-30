package warden

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
)

// A delayed callback after loss of the client must retain the obligation
// without consulting the runner. The empty runner would panic on any call.
func TestUninitializedCallbacks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pending := &Recovery{ID: "id", RequestID: "req", Instance: "guest", State: Due}
	if err := writeRecovery(recoveryPath(dir, "guest"), pending); err != nil {
		t.Fatal(err)
	}
	w := &Warden{cfg: Config{Host: "hv"}, dir: dir}
	w.handleSnapshotRequest(ctx, nil)
	w.handleBootVerified(ctx, nil)
	w.tendAll(ctx)
	w.pruneOldRhizodSnapshots(nil, InstanceInfo{Name: "guest", Snapshots: []SnapshotInfo{{Name: "rhizod-expired", CreatedAt: time.Unix(1, 0)}}}, "keep")
	if l := ListRecoveries(dir); len(l) != 1 || l[0].State != Due {
		t.Fatal("unresolved recovery discarded")
	}
}

func TestIncusBoundary(t *testing.T) {
	// Keep real tools unreachable even if an authority regression occurs.
	t.Setenv("PATH", t.TempDir())
	for _, mode := range []authority.Mode{authority.Disabled, authority.Observe, authority.Shadow} {
		e := ExecIncus{gate: authority.New("warden", mode)}
		ctx := context.Background()
		for op, err := range map[string]error{
			"snapshot":    e.CreateSnapshot(ctx, "guest", "snap"),
			"restore":     e.RestoreSnapshot(ctx, "guest", "snap"),
			"stop":        e.StopInstance(ctx, "guest"),
			"prune":       e.DeleteSnapshot(ctx, "guest", "snap"),
			"start":       e.StartInstance(ctx, "guest"),
			"restart_oci": e.RestartInstance(ctx, "guest"),
		} {
			if op == "stop" {
				op = "restore" // a part of it
			}
			if err == nil || err.Error() != "authority denied "+op {
				t.Errorf("%s %s: %v", mode, op, err)
			}
		}
	}
}

func TestConcurrentRecoveryMetrics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warden.prom")
	dir := t.TempDir()
	if err := writeRecovery(recoveryPath(dir, "guest"), &Recovery{ID: "id", Instance: "guest", State: Armed}); err != nil {
		t.Fatal(err)
	}
	w := &Warden{cfg: Config{MetricsFile: path}, dir: dir}
	var writers sync.WaitGroup
	for i := 0; i < 20; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			if err := w.flushMetrics(); err != nil {
				t.Errorf("publish recovery metrics: %v", err)
			}
		}()
	}
	writers.Wait()
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "rhizod_warden_armed_rollbacks 1\n") {
		t.Fatalf("recovery count missing: %v", err)
	}
}

func TestIncusSettled(t *testing.T) {
	op := func(class string, code int, url string) string {
		return `{"running":[{"class":"` + class + `","description":"Restoring snapshot","status_code":` + strconv.Itoa(code) +
			`,"resources":{"instances":["` + url + `"]}}]}`
	}
	for out, want := range map[string]bool{
		"":                                      true,
		"{}":                                    true,
		"nonsense":                              false,
		op("task", 103, "/1.0/instances/node1"): false,
		op("task", 103, "/1.0/instances/node1/snapshots/a"): false,
		op("task", 103, "/1.0/instances/node1?project=x"):   false,
		op("task", 103, "/1.0/instances/node10"):            true,
		op("task", 200, "/1.0/instances/node1"):             true,
		op("websocket", 103, "/1.0/instances/node1"):        true,
	} {
		if err := settled([]byte(out), "node1"); (err == nil) != want {
			t.Errorf("%s: %v", out, err)
		}
	}
}
