package executor

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/budget"
)

// Cleaner runs safe, argument-free ephemeral disk hygiene (mirrors ops/runbooks/disk_cleanup.yml).
type Cleaner interface {
	CleanEphemeral(ctx context.Context) error
}

// handleCleanEphemeral frees regenerated disk space (journal vacuum, package cache, dangling docker images, old /tmp).
// The request takes no parameters.
func (s *Server) handleCleanEphemeral(ctx context.Context, peer PeerCred, req Request, deny func(string, string) Response) Response {
	if s.deps.Gate == nil || !s.deps.Gate.Allow(OpCleanEphemeral, "ephemeral") {
		return deny("mode", "authority denied operation")
	}
	if err := s.checkHostResource(req.ResourceID, "disk", "ephemeral"); err != nil {
		return deny("resource", err.Error())
	}
	if req.Params != (Params{}) {
		return deny("params", "clean_ephemeral takes no parameters")
	}
	cleanFn := cleanEphemeralHost
	if c, ok := s.deps.Actuator.(Cleaner); ok {
		cleanFn = c.CleanEphemeral
	}
	charges := []budget.Charge{{Key: "clean-ephemeral", Max: 2, Window: 6 * time.Hour}}
	return s.executeGated(ctx, peer, req, "disk:ephemeral", charges, nil, deny, cleanFn)
}

func cleanEphemeralHost(ctx context.Context) error {
	var errs []string
	run := func(name string, args ...string) {
		if _, err := exec.LookPath(name); err != nil {
			return
		}
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Sprintf("%s %v: %v (%s)", name, args, err, strings.TrimSpace(string(out))))
		}
	}
	run("journalctl", "--vacuum-size=500M")
	if _, err := exec.LookPath("dnf"); err == nil {
		run("dnf", "clean", "all")
	} else if _, err := exec.LookPath("apt-get"); err == nil {
		run("apt-get", "clean")
	}
	if _, err := exec.LookPath("docker"); err == nil {
		run("docker", "builder", "prune", "-f", "--filter", "until=168h")
		run("docker", "image", "prune", "-f")
	}
	run("find", "/tmp", "/var/tmp", "-xdev", "-type", "f", "-atime", "+10", "-mtime", "+10",
		"!", "-path", "/var/tmp/node_exporter/*", "-delete")
	if len(errs) > 0 {
		return fmt.Errorf("clean_ephemeral partial errors: %s", strings.Join(errs, "; "))
	}
	return nil
}
