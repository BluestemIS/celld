// Package reflex restarts a unit without any model, and looks whether that has helped.
package reflex

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/sensor"
)

// Hands restarts units. It decides about limits, the pause switch and the lease of the host, and counts.
type Hands interface {
	Restart(ctx context.Context, unit, incident string, afterRepair bool) error
}

// Policy controls when the node asks for a restart.
type Policy struct {
	Gate       *authority.Gate
	Cooldown   time.Duration
	MaxPerHour int
	VerifyWait time.Duration
	Budget     *budget.Ledger // only read here
}

// ErrNotKnown means that the unit was restarted, and that nobody could read its state afterwards.
var ErrNotKnown = errors.New("state after the restart not known")

var pollEvery = time.Second // while a unit starts. Changed in tests

// Engine asks for restarts and verifies them.
type Engine struct {
	sys    sensor.SystemdRunner
	hands  Hands
	policy Policy
}

// New creates a reflex Engine with safe defaults.
func New(sys sensor.SystemdRunner, hands Hands, p Policy) *Engine {
	if p.Cooldown <= 0 {
		p.Cooldown = 20 * time.Second
	}
	if p.MaxPerHour <= 0 {
		p.MaxPerHour = 6
	}
	if p.VerifyWait <= 0 {
		p.VerifyWait = 2 * time.Second
	}
	return &Engine{sys: sys, hands: hands, policy: p}
}

// Allow tells whether the node would ask for a restart of unit now. The executor can still refuse it.
func (e *Engine) Allow(unit string) (bool, string) {
	if err := e.policy.Budget.Check(budget.Restart(unit, e.policy.MaxPerHour, e.policy.Cooldown)); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// RestartAndVerify has unit restarted and verifies it is active (and probe passes if configured). It looks for the first
// time after VerifyWait, because a unit can also fail right after its start, and then until start has passed. The lease of
// the host is free again by then: the executor has it only for the restart.
// afterRepair is for the one restart that belongs to a repair session. Sessions start when the restarts of the unit are
// used up, so it has a small limit of its own.
func (e *Engine) RestartAndVerify(ctx context.Context, unit, incident, probeURL string, start time.Duration, afterRepair bool) error {
	if !e.policy.Gate.Allow("restart", unit) {
		return fmt.Errorf("authority denied restart")
	}
	if err := e.hands.Restart(ctx, unit, incident, afterRepair); err != nil {
		return err
	}
	end := time.Now().Add(max(start, e.policy.VerifyWait))
	for wait := e.policy.VerifyWait; ; wait = pollEvery {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		over, err := e.verify(ctx, unit, probeURL)
		if err == nil || over || time.Now().Add(pollEvery).After(end) {
			return err
		}
	}
}

// verify looks once. over means that waiting does not help.
func (e *Engine) verify(ctx context.Context, unit, probeURL string) (over bool, err error) {
	state, err := e.sys.IsActive(ctx, unit)
	if err != nil || state == sensor.Unknown {
		return false, fmt.Errorf("unit %s: %w (%v)", unit, ErrNotKnown, err)
	}
	if state != "active" { // a unit that systemd starts again by itself is "activating", not "failed"
		return state == "failed" || state == "inactive", fmt.Errorf("unit %s state after restart: %s", unit, state)
	}
	if probeURL != "" {
		if _, err := sensor.ProbeHTTP(ctx, probeURL, 3*time.Second); err != nil {
			return false, fmt.Errorf("probe %s failed after restart: %w", probeURL, err)
		}
	}
	return false, nil
}
