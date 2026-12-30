//go:build freebsd

package executor

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const defaultSocketPath = "/var/run/rhizod/exec.sock"

func readPeerCred(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var (
		u    *unix.Xucred
		uerr error
	)
	if cerr := raw.Control(func(fd uintptr) {
		u, uerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); cerr != nil {
		return PeerCred{}, cerr
	}
	if uerr != nil {
		return PeerCred{}, uerr
	}
	var gid uint32
	if u.Ngroups > 0 {
		gid = uint32(u.Groups[0])
	}
	return PeerCred{UID: u.Uid, GID: gid}, nil
}

type platformActuator struct{}

func defaultUnitActuator() UnitActuator { return platformActuator{} }

var scrubbedExecEnv = []string{
	"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	"LC_ALL=C",
	"HOME=/nonexistent",
}

func rcName(unit string) string { return strings.TrimSuffix(unit, ".service") }

func runScrubbed(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = scrubbedExecEnv
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (platformActuator) Status(ctx context.Context, unit string) (string, error) {
	_, err := runScrubbed(ctx, "/usr/sbin/service", rcName(unit), "status")
	if err != nil {
		return "inactive", nil
	}
	return "active", nil
}

func (platformActuator) Restart(ctx context.Context, unit string) error {
	out, err := runScrubbed(ctx, "/usr/sbin/service", rcName(unit), "restart")
	if err != nil {
		return fmt.Errorf("service %s restart: %w (%s)", rcName(unit), err, out)
	}
	return nil
}

func (platformActuator) Reload(ctx context.Context, unit string) error {
	out, err := runScrubbed(ctx, "/usr/sbin/service", rcName(unit), "reload")
	if err != nil {
		return fmt.Errorf("service %s reload: %w (%s)", rcName(unit), err, out)
	}
	return nil
}

func (platformActuator) Settled(ctx context.Context, unit string) (string, error) {
	return (platformActuator{}).Status(ctx, unit)
}
