package executor

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/journal"
)

type fakeMesh struct {
	*fakePause
	*fakeLeaseStore
	connected bool
	control   error
}

func (*fakeMesh) PublishRecord(string, journal.Record) error { return nil }
func (m *fakeMesh) Connected() bool                          { return m.connected }
func (m *fakeMesh) ControlUsable() error                     { return m.control }

// In observe mode no request asks for the mesh or the pause switch.
func TestMetricsShowMeshAndPauseSwitch(t *testing.T) {
	dir := t.TempDir()
	m := &fakeMesh{fakePause: &fakePause{}, fakeLeaseStore: newFakeLeaseStore(), connected: true}
	srv, err := Open(Config{Host: "node1", AllowedUIDs: []uint32{1}, BudgetFile: filepath.Join(dir, "budgets.json")}, authority.New("execd", authority.Observe), m, nil, &fakeActuator{})
	if err != nil {
		t.Fatal(err)
	}
	check := func(lines ...string) {
		t.Helper()
		text := srv.Metrics()
		for _, l := range lines {
			if !strings.Contains(text, "\n"+l+"\n") {
				t.Errorf("no %s in\n%s", l, text)
			}
		}
	}
	check("rhizod_execd_nats_connected 1", `rhizod_control_usable{role="execd"} 1`)
	m.connected = false
	check("rhizod_execd_nats_connected 0", `rhizod_control_usable{role="execd"} 1`)
	m.connected, m.control = true, errors.New("damaged")
	check("rhizod_execd_nats_connected 1", `rhizod_control_usable{role="execd"} 0`)

	alone, err := NewServer(Config{Host: "node1", AllowedUIDs: []uint32{1}}, Deps{Gate: authority.New("execd", authority.Observe)})
	if err != nil {
		t.Fatal(err)
	}
	srv = alone
	check("rhizod_execd_nats_connected 0")
}
