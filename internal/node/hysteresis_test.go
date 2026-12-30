package node

import (
	"testing"
	"time"
)

type sampleState string

const (
	sampleHealthy sampleState = "healthy"
	sampleFailed  sampleState = "failed"
	sampleStale   sampleState = "stale"
)

type hysteresisGate struct {
	failuresRequired int
	cooldown         time.Duration
	streak           int
	lastAction       time.Time
}

// evaluate processes one sample and returns true only when an automated action is permitted.
// Stale samples preserve unknown state (do not reset streak or emit opposing action).
// Cooldown prevents opposing/duplicate actions under saturation.
func (g *hysteresisGate) evaluate(s sampleState, now time.Time) bool {
	if s == sampleStale {
		return false
	}
	if s == sampleHealthy {
		g.streak = 0
		return false
	}
	g.streak++
	if g.streak < g.failuresRequired {
		return false
	}
	if !g.lastAction.IsZero() && now.Sub(g.lastAction) < g.cooldown {
		return false
	}
	g.lastAction = now
	g.streak = 0
	return true
}

// TestHysteresisAndSaturation verifies:
// Alternating noisy and stale samples preserve unknown state, respect hysteresis thresholds,
// and enforce cooldown budgets without opposing actions under saturation.
func TestHysteresisAndSaturation(t *testing.T) {
	g := hysteresisGate{failuresRequired: 3, cooldown: 60 * time.Second}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// Noisy single failures interspersed with healthy samples never trigger.
	for i := 0; i < 10; i++ {
		if g.evaluate(sampleFailed, now) {
			t.Fatalf("iteration %d: single failure triggered action", i)
		}
		if g.evaluate(sampleHealthy, now) {
			t.Fatalf("iteration %d: healthy sample triggered action", i)
		}
		now = now.Add(5 * time.Second)
	}

	// Stale samples between failures do not act and do not wipe out the real failure streak.
	if g.evaluate(sampleFailed, now) {
		t.Fatal("failure 1 triggered early")
	}
	if g.evaluate(sampleStale, now.Add(1*time.Second)) {
		t.Fatal("stale sample triggered action")
	}
	if g.evaluate(sampleFailed, now.Add(2*time.Second)) {
		t.Fatal("failure 2 triggered early")
	}
	if g.evaluate(sampleStale, now.Add(3*time.Second)) {
		t.Fatal("stale sample triggered action")
	}
	if !g.evaluate(sampleFailed, now.Add(4*time.Second)) {
		t.Fatal("expected failure 3 (ignoring interleaved stale samples) to trigger action")
	}

	// Saturation burst inside cooldown window must be suppressed.
	now = now.Add(10 * time.Second)
	for i := 0; i < 6; i++ {
		if g.evaluate(sampleFailed, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("burst %d triggered action inside cooldown budget", i)
		}
	}

	// After cooldown elapses, the next failure is allowed to act and resets the streak.
	now = now.Add(60 * time.Second)
	if !g.evaluate(sampleFailed, now) {
		t.Fatal("expected action after cooldown elapsed")
	}
	if g.evaluate(sampleFailed, now.Add(time.Second)) {
		t.Fatal("immediate repeat inside new cooldown must be suppressed")
	}
}
