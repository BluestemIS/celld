package warden

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
)

const maxCapturedLogBytes = 4000

var safeIdentifierRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// IsValidIdentifier checks that an Incus instance or snapshot name is safe to pass directly to exec.
func IsValidIdentifier(s string) bool {
	return safeIdentifierRe.MatchString(s)
}

// SnapshotInfo describes an Incus snapshot entry returned by `incus list -f json`.
type SnapshotInfo struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// InstanceInfo describes an Incus instance entry returned by `incus list -f json`.
type InstanceInfo struct {
	Name      string            `json:"name"`
	Status    string            `json:"status"`
	Type      string            `json:"type"`
	Location  string            `json:"location"`
	Config    map[string]string `json:"config"`
	Snapshots []SnapshotInfo    `json:"snapshots"`
}

// Complete is false for a moment while Incus stops or starts the instance: the status is Error, and the rest is missing.
func (i InstanceInfo) Complete() bool { return i.UUID() != "" && !strings.EqualFold(i.Status, "error") }

// UUID stays the same for the life of an instance, also after a restore.
func (i InstanceInfo) UUID() string { return i.Config["volatile.uuid"] }

// IncusRunner abstracts hypervisor Incus/ZFS/systemd calls for clean unit and integration testing.
type IncusRunner interface {
	ListInstances(ctx context.Context) ([]InstanceInfo, error)
	CreateSnapshot(ctx context.Context, instance, name string) error
	// StopInstance returns nil only when the instance is stopped.
	StopInstance(ctx context.Context, instance string) error
	// RestoreSnapshot needs a stopped instance and leaves it stopped.
	RestoreSnapshot(ctx context.Context, instance, name string) error
	DeleteSnapshot(ctx context.Context, instance, name string) error
	StartInstance(ctx context.Context, instance string) error
	RestartInstance(ctx context.Context, instance string) error
	CaptureLogs(ctx context.Context, instance string) string
	ZPoolHealthy(ctx context.Context) (bool, string)
	BackupActive(ctx context.Context) bool
	// Settled returns nil when Incus has nothing left to do for instance.
	Settled(ctx context.Context, instance string) error
}

// ExecIncus executes real incus, zpool, and systemctl commands directly (never via a shell).
type ExecIncus struct {
	gate   *authority.Gate
	backup string // backup_unit
}

func (ExecIncus) ListInstances(ctx context.Context) ([]InstanceInfo, error) {
	cmd := exec.CommandContext(ctx, "incus", "list", "-f", "json")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("incus list -f json: %w", err)
	}
	var list []InstanceInfo
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parse incus list json: %w", err)
	}
	return list, nil
}

func (e ExecIncus) CreateSnapshot(ctx context.Context, instance, name string) error {
	if !e.gate.Allow("snapshot", instance) {
		return fmt.Errorf("authority denied snapshot")
	}

	if !IsValidIdentifier(instance) || !IsValidIdentifier(name) {
		return fmt.Errorf("invalid instance or snapshot identifier (%q, %q)", instance, name)
	}
	cmd := exec.CommandContext(ctx, "incus", "snapshot", "create", instance, name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("incus snapshot create %s %s: %w (%s)", instance, name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (ExecIncus) Settled(ctx context.Context, instance string) error {
	out, err := exec.CommandContext(ctx, "incus", "query", "/1.0/operations?recursion=1").Output()
	if err != nil {
		return fmt.Errorf("incus operations: %w", err)
	}
	return settled(out, instance)
}

// settled reads the operations by state. A shell in the guest is no task and does not count.
func settled(out []byte, instance string) error {
	if len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	var byState map[string][]struct {
		Class       string              `json:"class"`
		Description string              `json:"description"`
		StatusCode  int                 `json:"status_code"`
		Resources   map[string][]string `json:"resources"`
	}
	if err := json.Unmarshal(out, &byState); err != nil {
		return fmt.Errorf("incus operations: %w", err)
	}
	for _, ops := range byState {
		for _, op := range ops {
			if op.Class != "task" || op.StatusCode >= 200 { // from 200 on it has ended
				continue
			}
			for _, urls := range op.Resources {
				for _, u := range urls {
					if slices.Contains(strings.Split(strings.SplitN(u, "?", 2)[0], "/"), instance) {
						return fmt.Errorf("incus is at work: %s", op.Description)
					}
				}
			}
		}
	}
	return nil
}

// StopInstance is part of a restore and needs the same authority. The state decides, not the message of a failed stop.
func (e ExecIncus) StopInstance(ctx context.Context, instance string) error {
	if !e.gate.Allow("restore", instance) {
		return fmt.Errorf("authority denied restore")
	}
	if !IsValidIdentifier(instance) {
		return fmt.Errorf("invalid instance identifier %q", instance)
	}
	out, stopErr := exec.CommandContext(ctx, "incus", "stop", "--force", instance).CombinedOutput()
	list, err := e.ListInstances(ctx)
	if err != nil {
		return err
	}
	for _, i := range list {
		if i.Name == instance && strings.EqualFold(i.Status, "stopped") {
			return nil
		}
	}
	return fmt.Errorf("incus stop %s: not stopped: %v (%s)", instance, stopErr, strings.TrimSpace(string(out)))
}

func (e ExecIncus) RestoreSnapshot(ctx context.Context, instance, name string) error {
	if !e.gate.Allow("restore", instance) {
		return fmt.Errorf("authority denied restore")
	}

	if !IsValidIdentifier(instance) || !IsValidIdentifier(name) {
		return fmt.Errorf("invalid instance or snapshot identifier (%q, %q)", instance, name)
	}
	cmd := exec.CommandContext(ctx, "incus", "snapshot", "restore", instance, name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("incus snapshot restore %s %s: %w (%s)", instance, name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecIncus) DeleteSnapshot(ctx context.Context, instance, name string) error {
	if !e.gate.Allow("prune", instance) {
		return fmt.Errorf("authority denied prune")
	}

	if !IsValidIdentifier(instance) || !IsValidIdentifier(name) {
		return fmt.Errorf("invalid instance or snapshot identifier (%q, %q)", instance, name)
	}
	cmd := exec.CommandContext(ctx, "incus", "snapshot", "delete", instance, name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("incus snapshot delete %s %s: %w (%s)", instance, name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecIncus) StartInstance(ctx context.Context, instance string) error {
	if !e.gate.Allow("start", instance) {
		return fmt.Errorf("authority denied start")
	}

	if !IsValidIdentifier(instance) {
		return fmt.Errorf("invalid instance identifier %q", instance)
	}
	cmd := exec.CommandContext(ctx, "incus", "start", instance)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "already running") {
			return nil
		}
		return fmt.Errorf("incus start %s: %w (%s)", instance, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecIncus) RestartInstance(ctx context.Context, instance string) error {
	if !e.gate.Allow("restart_oci", instance) {
		return fmt.Errorf("authority denied restart_oci")
	}

	if !IsValidIdentifier(instance) {
		return fmt.Errorf("invalid instance identifier %q", instance)
	}
	cmd := exec.CommandContext(ctx, "incus", "restart", instance)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("incus restart %s: %w (%s)", instance, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (ExecIncus) CaptureLogs(ctx context.Context, instance string) string {
	if !IsValidIdentifier(instance) {
		return ""
	}
	cmd := exec.CommandContext(ctx, "incus", "info", "--show-log", instance)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return fmt.Sprintf("capture logs failed: %v", err)
	}
	if len(out) > maxCapturedLogBytes {
		return string(out[len(out)-maxCapturedLogBytes:])
	}
	return string(out)
}

func (ExecIncus) ZPoolHealthy(ctx context.Context) (bool, string) {
	cmd := exec.CommandContext(ctx, "zpool", "status", "-x")
	out, err := cmd.CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return false, msg
	}
	return msg == "all pools are healthy", msg
}

func (e ExecIncus) BackupActive(ctx context.Context) bool {
	if e.backup == "" {
		return false
	}
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", "--", e.backup)
	out, _ := cmd.Output()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating"
}
