// Package reflex restarts a unit without any model, and looks whether that has helped.
package reflex

import (
	"context"
	"fmt"
	"time"

	"celld/internal/authority"
	"celld/internal/budget"
	"celld/internal/sensor"
)

// Hands restarts units. It decides about limits, the pause switch and the lease of the host, and counts.
type Hands interface {
	Restart(ctx context.Context, unit, incident string, afterRepair bool) error
}

// Policy controls when the cell asks for a restart.
type Policy struct {
	Gate       *authority.Gate
	Cooldown   time.Duration
	MaxPerHour int
	VerifyWait time.Duration
	Budget     *budget.Ledger // only read here
}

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

// Allow tells whether the cell would ask for a restart of unit now. The executor can still refuse it.
func (e *Engine) Allow(unit string) (bool, string) {
	if err := e.policy.Budget.Check(budget.Restart(unit, e.policy.MaxPerHour, e.policy.Cooldown)); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// RestartAndVerify has unit restarted and verifies it is active (and probe passes if configured).
// afterRepair is for the one restart that belongs to a repair session. Sessions start when the restarts of the unit are
// used up, so it has a small limit of its own.
func (e *Engine) RestartAndVerify(ctx context.Context, unit, incident, probeURL string, afterRepair bool) error {
	if !e.policy.Gate.Allow("restart", unit) {
		return fmt.Errorf("authority denied restart")
	}
	if err := e.hands.Restart(ctx, unit, incident, afterRepair); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(e.policy.VerifyWait):
	}
	state, err := e.sys.IsActive(ctx, unit)
	if err != nil || state != "active" {
		return fmt.Errorf("unit %s state after restart: %s (%v)", unit, state, err)
	}
	if probeURL != "" {
		if _, err := sensor.ProbeHTTP(ctx, probeURL, 3*time.Second); err != nil {
			return fmt.Errorf("probe %s failed after restart: %w", probeURL, err)
		}
	}
	return nil
}
