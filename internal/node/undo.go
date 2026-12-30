package node

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/selfcare"
	"github.com/BluestemIS/rhizod/internal/sensor"
	"github.com/BluestemIS/rhizod/internal/warden"
)

// grantWait is how long the Warden may take for a snapshot.
const grantWait = 90 * time.Second

// UndoConfig has the keys for the messages with the Warden, which are signed. Needed with self_care.snapshot.
type UndoConfig struct {
	KeyFile         string `yaml:"key_file"`
	TrustedKeysFile string `yaml:"trusted_keys_file"`

	Wait time.Duration `yaml:"-"` // for an answer, default grantWait. Shorter in tests
}

// undo asks the Warden for a snapshot and tells it later how the update went. The Warden goes back by itself.
type undo struct {
	host, hypervisor string
	nc               *nervous.Client
	sign             *envelope.Signer
	guard            *envelope.Guard
	wait             time.Duration

	mu   sync.Mutex
	subs map[string]*nats.Subscription // by the request whose answers are heard
}

func newUndo(cfg Config, nc *nervous.Client) (*undo, error) {
	if cfg.Hypervisor == "" {
		return nil, errors.New("this host has no hypervisor")
	}
	key, err := gitops.LoadPrivateKey(cfg.Undo.KeyFile)
	if err != nil {
		return nil, err
	}
	trust, err := gitops.LoadTrustStore(cfg.Undo.TrustedKeysFile)
	if err != nil {
		return nil, err
	}
	guard, err := envelope.NewGuard("undo", filepath.Join(filepath.Dir(cfg.BudgetFile), "seen-undo.log"), trust)
	if err != nil {
		return nil, err
	}
	wait := cfg.Undo.Wait
	if wait <= 0 {
		wait = grantWait
	}
	return &undo{host: cfg.Host, hypervisor: cfg.Hypervisor, nc: nc, sign: envelope.NewSigner(cfg.Host, envelope.Node, key), guard: guard,
		wait: wait, subs: make(map[string]*nats.Subscription)}, nil
}

func (u *undo) hear(id string, fn func(warden.SnapshotGrant)) (*nats.Subscription, error) {
	return u.nc.SubscribeAll(warden.SnapshotGrantSubject(u.hypervisor, id), func(m *nats.Msg) {
		g, from, err := envelope.Receive[warden.SnapshotGrant](u.guard, envelope.SnapshotGrant, m)
		if err != nil {
			log.Printf("rhizod undo: %v", err)
			return
		}
		if from == u.hypervisor && g.RequestID == id && g.Instance == u.host {
			fn(g)
		}
	})
}

// errDenied means that the Warden has said no, so it waits for nothing.
var errDenied = errors.New("the Warden refuses a snapshot")

// snapshot returns when this host has a snapshot that the Warden goes back to unless it hears something good in time.
func (u *undo) snapshot(ctx context.Context, id string, within time.Duration) error {
	got := make(chan warden.SnapshotGrant, 1)
	sub, err := u.hear(id, func(g warden.SnapshotGrant) {
		select {
		case got <- g:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	if err := u.nc.Conn().FlushTimeout(5 * time.Second); err != nil {
		return err
	}
	if err := u.sign.Publish(u.nc.Conn(), envelope.SnapshotRequest, warden.SnapshotRequestSubject(u.host), warden.SnapshotRequest{
		RequestID: id, IncidentID: id, Host: u.host, Hypervisor: u.hypervisor, Instance: u.host, Reason: "before the updates of this host",
		RollbackAfterSec: int(within / time.Second), Timestamp: time.Now().UTC()}); err != nil {
		return err
	}
	select {
	case g := <-got:
		if !g.Approved {
			return fmt.Errorf("%w: %s", errDenied, g.Reason)
		}
		return nil
	case <-time.After(u.wait):
		return fmt.Errorf("no answer from the Warden on %s", u.hypervisor)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// report tells the Warden what is owed to it, once per call, until it answers.
func (u *undo) report(care *selfcare.Keeper, now time.Time) {
	owes := care.Owes(now)
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, sub := range u.subs {
		if !slices.ContainsFunc(owes, func(o selfcare.Owed) bool { return o.Request == id }) {
			_ = sub.Unsubscribe()
			delete(u.subs, id)
		}
	}
	for _, o := range owes {
		if u.subs[o.Request] == nil {
			sub, err := u.hear(o.Request, func(g warden.SnapshotGrant) {
				// The late answer to the request itself says armed, or no. Reserved means that the snapshot is still being
				// made, and that the Warden waits for a report after it.
				if !g.Approved || g.State != "" && g.State != warden.Armed && g.State != warden.Reserved {
					care.Answered(g.RequestID)
				}
			})
			if err != nil {
				log.Printf("rhizod undo: %v", err)
				continue
			}
			u.subs[o.Request] = sub
		}
		if err := u.sign.Publish(u.nc.Conn(), envelope.BootVerified, warden.BootVerifiedSubject(u.host), warden.BootVerified{
			RequestID: o.Request, IncidentID: o.Request, Host: u.host, Hypervisor: u.hypervisor, Instance: u.host,
			Healthy: o.Healthy, Detail: o.Detail, Timestamp: now.UTC()}); err != nil {
			log.Printf("rhizod undo: report not sent, trying again: %v", err)
		}
	}
}

// update installs the updates of the host. It takes minutes, so it runs beside the ticks.
func (c *Node) update(ctx context.Context) {
	if id := c.care.Request(); id != "" {
		err := errors.New("no keys for the messages with the Warden")
		if c.undo != nil {
			err = c.undo.snapshot(ctx, id, selfcare.UndoAfter)
		}
		if err == nil {
			err = c.care.HasSnapshot()
		}
		if err != nil {
			c.care.End(c.cfg.Host, selfcare.Refused, err, time.Now())
			if c.undo == nil || errors.Is(err, errDenied) {
				c.care.Answered(id)
			}
			return
		}
	}
	var err error
	if c.care.Installs() {
		err = c.hands.Update(ctx)
	}
	var no *executor.Denied
	end := selfcare.Installed
	switch {
	case errors.As(err, &no):
		end = selfcare.Refused
	case errors.Is(err, executor.ErrNoAnswer):
		end = selfcare.NoAnswer
	case err != nil:
		end = selfcare.Broken
	}
	c.care.End(c.cfg.Host, end, err, time.Now())
}

// restartHost asks for the restart of the host. The node that comes after it sees whether it has happened.
func (c *Node) restartHost(ctx context.Context) {
	began := time.Now()
	if err := c.hands.RestartHost(ctx); err != nil && ctx.Err() == nil && time.Since(began) < restartSoon {
		c.care.NotRestarted(c.cfg.Host, err, time.Now())
	}
}

// restartSoon is less than the executor waits for the host to go down. An error before that means that it does not.
const restartSoon = 4 * time.Minute

// beyondUnits tells how the host is beyond the units that the node watches: which others have failed, and whether the
// brokers of a group are complete.
func (c *Node) beyondUnits(ctx context.Context) (failed []string, blind string) {
	if s, ok := c.sys.(sensor.FailedLister); ok {
		var err error
		if failed, err = s.FailedUnits(ctx); err != nil {
			return nil, "failed units unknown: " + err.Error()
		}
	}
	if c.care.NeedsPeers() {
		if err := c.nc.FullStrength(); err != nil {
			return failed, "mesh not complete: " + err.Error()
		}
	}
	return failed, ""
}
