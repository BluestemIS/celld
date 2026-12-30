// Package exectest runs a real executor behind a real socket for the tests of the roles that use it.
package exectest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
)

// Units stands for systemd.
type Units interface {
	IsActive(ctx context.Context, unit string) (string, error)
	Restart(ctx context.Context, unit string) error
}

type actuator struct{ Units }

func (a actuator) Status(ctx context.Context, unit string) (string, error) {
	return a.IsActive(ctx, unit)
}
func (a actuator) Reload(context.Context, string) error { return nil }
func (a actuator) Update(ctx context.Context) error {
	if u, ok := a.Units.(executor.Updater); ok {
		return u.Update(ctx)
	}
	return errors.New("no updates in this test")
}
func (a actuator) RestartHost(ctx context.Context) error {
	if r, ok := a.Units.(executor.Restarter); ok {
		return r.RestartHost(ctx)
	}
	return errors.New("no restart in this test")
}
func (a actuator) Settled(ctx context.Context, unit string) (string, error) {
	if s, ok := a.Units.(interface {
		Settled(context.Context, string) (string, error)
	}); ok {
		return s.Settled(ctx, unit)
	}
	return a.IsActive(ctx, unit)
}

// Exec is a running executor.
type Exec struct {
	*executor.Client
	Server *executor.Server
}

// Start runs an executor in mode enforce until the test ends.
func Start(t testing.TB, cfg executor.Config, mesh executor.Mesh, units Units, keys envelope.Keys) Exec {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rhizod-exec-") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	cfg.SocketPath, cfg.AllowedUIDs = filepath.Join(dir, "exec.sock"), []uint32{uint32(os.Getuid())}
	srv, err := executor.Open(cfg, authority.New("execd", authority.Enforce), mesh, keys, actuator{units})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		_ = os.RemoveAll(dir)
	})
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			return Exec{executor.NewClient(cfg.SocketPath), srv}
		}
		if time.Now().After(end) {
			t.Fatal("the executor did not start")
		}
	}
}
