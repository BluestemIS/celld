//go:build linux

package executor

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const defaultSocketPath = "/run/rhizod/exec.sock"

func readPeerCred(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var (
		u    *unix.Ucred
		uerr error
	)
	if cerr := raw.Control(func(fd uintptr) {
		u, uerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); cerr != nil {
		return PeerCred{}, cerr
	}
	if uerr != nil {
		return PeerCred{}, uerr
	}
	return PeerCred{PID: int(u.Pid), UID: u.Uid, GID: u.Gid}, nil
}

type platformActuator struct{}

func defaultUnitActuator() UnitActuator { return platformActuator{} }

var scrubbedExecEnv = []string{
	"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	"LC_ALL=C",
	"HOME=/nonexistent",
}

func runScrubbed(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = scrubbedExecEnv
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (platformActuator) Status(ctx context.Context, unit string) (string, error) {
	out, err := runScrubbed(ctx, "systemctl", "is-active", "--", unit)
	if out == "" && err != nil {
		return "unknown", err
	}
	return out, nil
}

func (platformActuator) Restart(ctx context.Context, unit string) error {
	_, _ = runScrubbed(ctx, "systemctl", "reset-failed", "--", unit)
	out, err := runScrubbed(ctx, "systemctl", "restart", "--", unit)
	if err != nil {
		return fmt.Errorf("systemctl restart %s: %w (%s)", unit, err, out)
	}
	return nil
}

// Update waits for the end, because the unit is of type oneshot. If ctx ends, the unit goes on. An update of systemd cuts
// the connection of systemctl while the unit goes on, so after an error systemd is asked how the unit is.
func (platformActuator) Update(ctx context.Context) error {
	out, err := runScrubbed(ctx, "systemctl", "start", "--", UpdateUnit)
	if err == nil {
		return nil
	}
	err = fmt.Errorf("systemctl start %s: %w (%s)", UpdateUnit, err, out)
	return updateEnd(ctx, err, 2*time.Second, func() (string, error) {
		return runScrubbed(ctx, "systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "--", UpdateUnit)
	})
}

// updateEnd waits until the unit no longer works. A failed unit stays failed. One that is inactive has ended well or never
// began, which the next package scan shows.
func updateEnd(ctx context.Context, started error, pause time.Duration, show func() (string, error)) error {
	for silent := 0; silent < 30; {
		out, err := show()
		has := func(line string) bool { return slices.Contains(strings.Split(strings.TrimSpace(out), "\n"), line) }
		switch {
		case err != nil:
			silent++
		case has("LoadState=loaded") && has("ActiveState=inactive"):
			return nil
		case has("ActiveState=activating"), has("ActiveState=deactivating"):
			silent = 0
		default:
			return started
		}
		select {
		case <-ctx.Done():
			return started
		case <-time.After(pause):
		}
	}
	return started
}

// RestartHost returns when systemd has taken the request. In a container it ends the container, which Incus starts again.
func (platformActuator) RestartHost(ctx context.Context) error {
	if out, err := runScrubbed(ctx, "systemctl", "reboot"); err != nil {
		return fmt.Errorf("systemctl reboot: %w (%s)", err, out)
	}
	return nil
}

func (platformActuator) Reload(ctx context.Context, unit string) error {
	out, err := runScrubbed(ctx, "systemctl", "reload", "--", unit)
	if err != nil {
		return fmt.Errorf("systemctl reload %s: %w (%s)", unit, err, out)
	}
	return nil
}

func (platformActuator) Settled(ctx context.Context, unit string) (string, error) {
	out, err := runScrubbed(ctx, "systemctl", "show", "-p", "Job", "-p", "ActiveState", "--", unit)
	if err != nil {
		return "", fmt.Errorf("systemctl show %s: %w", unit, err)
	}
	return settled(out)
}

func settled(out string) (string, error) {
	state := ""
	for _, field := range strings.Fields(out) {
		k, v, _ := strings.Cut(field, "=")
		if k == "Job" && v != "" && v != "0" {
			return "", fmt.Errorf("systemd job %s is running", v)
		}
		if k == "ActiveState" {
			state = v
		}
	}
	switch state {
	case "active", "inactive", "failed":
		return state, nil
	}
	return "", fmt.Errorf("unit is %q", state)
}
