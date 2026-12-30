package gitops

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nuid"
)

// ManagedFile maps a repository-relative path under hosts/<host>/ to a local file path. Its mode and the unit that is
// restarted with it are in allow_files of the executor.
type ManagedFile struct {
	RepoPath  string `yaml:"repo_path"`
	LocalPath string `yaml:"local_path"`
}

// PullConfig configures signed Pull-GitOps convergence for a host node.
type PullConfig struct {
	Enabled      bool          `yaml:"pull_enabled"`
	IntervalSec  int           `yaml:"pull_interval_sec"`
	GateHost     string        `yaml:"gate_host"`
	ManagedFiles []ManagedFile `yaml:"managed_files"`
}

// Converger verifies Steward-signed HostState payloads and hands files that differ to the executor.
type Converger struct {
	host       string
	cfg        PullConfig
	nc         *nervous.Client
	sign       *envelope.Signer
	guard      *envelope.Guard
	hands      executor.Hands
	applying   sync.Mutex // a push can come during a poll
	onConverge func(sha, localPath string)
}

// NewConverger creates a Pull-GitOps Converger. It asks with sign and takes only answers that guard accepts.
func NewConverger(host string, cfg PullConfig, nc *nervous.Client, sign *envelope.Signer, guard *envelope.Guard, hands executor.Caller) *Converger {
	if cfg.IntervalSec <= 0 {
		cfg.IntervalSec = 60
	}
	return &Converger{
		host:  host,
		cfg:   cfg,
		nc:    nc,
		sign:  sign,
		guard: guard,
		hands: executor.Hands{Host: host, Caller: hands},
	}
}

// SetOnConverge sets an optional callback invoked for each file updated during convergence.
func (c *Converger) SetOnConverge(fn func(sha, localPath string)) {
	c.onConverge = fn
}

// Run subscribes to instant push updates on StateSubject(host), converges once immediately,
// and then polls every IntervalSec until ctx is cancelled.
func (c *Converger) Run(ctx context.Context) error {
	sub, err := c.nc.SubscribeAll(StateSubject(c.host), func(m *nats.Msg) {
		st, err := c.receive(m)
		if err != nil {
			log.Printf("rhizod converge: %v", err)
			return
		}
		if _, err := c.applyState(ctx, st); err != nil {
			log.Printf("rhizod converge: pushed apply failed: %v", err)
		}
	})
	if err != nil {
		return fmt.Errorf("subscribe %s: %w", StateSubject(c.host), err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	if _, sha, err := c.ConvergeOnce(ctx); err != nil {
		log.Printf("rhizod converge: initial pull skipped/failed: %v", err)
	} else if sha != "" {
		log.Printf("rhizod converge: initial sync ok host=%s sha=%s", c.host, sha)
	}

	ticker := time.NewTicker(time.Duration(c.cfg.IntervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, _, err := c.ConvergeOnce(ctx); err != nil {
				log.Printf("rhizod converge: poll skipped/failed: %v", err)
			}
		}
	}
}

// ConvergeOnce requests the latest signed HostState from the Steward and applies any drift fixes.
func (c *Converger) ConvergeOnce(ctx context.Context) (int, string, error) {
	if !c.nc.Gate().Allow("converge", c.host) {
		return 0, "", fmt.Errorf("authority denied convergence")
	}

	if paused, reason, err := c.nc.IsPaused(ctx, c.host); paused || err != nil {
		return 0, "", fmt.Errorf("paused or quorum lost: %s", reason)
	}
	replySubj := protocol.PullReplyPrefix(c.host) + nuid.Next()
	replyCh := make(chan HostState, 1)
	sub, err := c.nc.SubscribeAll(replySubj, func(m *nats.Msg) {
		// A bad answer must not take the place of the good one.
		st, err := c.receive(m)
		if err != nil {
			log.Printf("rhizod converge: %v", err)
			return
		}
		select {
		case replyCh <- st:
		default:
		}
	})
	if err != nil {
		return 0, "", fmt.Errorf("subscribe reply inbox: %w", err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = c.nc.Conn().FlushTimeout(2 * time.Second)

	if err := c.sign.Publish(c.nc.Conn(), envelope.Pull, PullSubject(c.host), PullRequest{Host: c.host, Reply: replySubj}); err != nil {
		return 0, "", fmt.Errorf("publish pull request %s: %w", PullSubject(c.host), err)
	}

	var st HostState
	select {
	case st = <-replyCh:
	case <-time.After(5 * time.Second):
		return 0, "", fmt.Errorf("timed out waiting for HostState on %s", replySubj)
	case <-ctx.Done():
		return 0, "", ctx.Err()
	}
	changed, err := c.applyState(ctx, st)
	return changed, st.CommitSHA, err
}

// receive checks who signed a HostState, and that it is new and meant for this host.
func (c *Converger) receive(m *nats.Msg) (HostState, error) {
	st, from, err := envelope.Receive[HostState](c.guard, envelope.State, m)
	switch {
	case err != nil:
		return st, err
	case st.GateHost != from:
		return st, fmt.Errorf("%s sent a state of gate_host %q", from, st.GateHost)
	case c.cfg.GateHost != "" && from != c.cfg.GateHost:
		return st, fmt.Errorf("gate_host mismatch: got %q want %q", from, c.cfg.GateHost)
	case st.Host != c.host:
		return st, fmt.Errorf("host mismatch: got %q want %q", st.Host, c.host)
	}
	return st, nil
}

// applyState has files that differ replaced. st comes from receive.
func (c *Converger) applyState(ctx context.Context, st HostState) (int, error) {
	if !c.nc.Gate().Allow("converge", c.host) {
		return 0, fmt.Errorf("authority denied convergence")
	}

	if paused, reason, err := c.nc.IsPaused(ctx, c.host); paused || err != nil {
		return 0, fmt.Errorf("paused or quorum lost: %s", reason)
	}
	c.applying.Lock()
	defer c.applying.Unlock()
	changed := 0
	var failed []error
	for _, mf := range c.cfg.ManagedFiles {
		desired, ok := st.Files[mf.RepoPath]
		differs := func() bool {
			current, err := os.ReadFile(mf.LocalPath)
			return err != nil || string(current) != desired
		}
		if !ok || !differs() {
			continue
		}
		if !c.nc.Gate().Allow("converge", mf.LocalPath) {
			return changed, fmt.Errorf("authority denied convergence")
		}
		var approval *envelope.FileApproval
		if a, ok := st.Approvals[mf.RepoPath]; ok {
			approval = &a
		}
		err := c.hands.ApplyFile(ctx, mf.LocalPath, []byte(desired), approval)
		var no *executor.Denied
		if err != nil && (errors.As(err, &no) || differs()) {
			failed = append(failed, fmt.Errorf("%s: %w", mf.LocalPath, err)) // one file must not hold up the others
			continue
		}
		changed++
		result, detail := "applied", fmt.Sprintf("sha=%s repo=%s local=%s", st.CommitSHA, mf.RepoPath, mf.LocalPath)
		if err != nil { // the file is in place, but its unit was not restarted
			result, detail = "failed", detail+" err="+err.Error()
			failed = append(failed, fmt.Errorf("%s: %w", mf.LocalPath, err))
		}
		log.Printf("rhizod host=%s event=gitops_converged detail=%q", c.host, detail)
		if c.nc.Connected() {
			_ = c.nc.PublishAudit(protocol.AuditEvent{
				Host:   c.host,
				Event:  "gitops_converged",
				Action: "pull_converge",
				Result: result,
				Detail: detail,
			})
		}
		if c.onConverge != nil {
			c.onConverge(st.CommitSHA, mf.LocalPath)
		}
	}
	return changed, errors.Join(failed...)
}
