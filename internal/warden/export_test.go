package warden

import (
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/hyper"
)

func init() { leaseTTL = 4 * time.Second }

// SetBoot makes the Wardens that start from now on see another boot.
func SetBoot(id string) (undo func()) {
	readUptime = func() (string, time.Duration, error) {
		_, up, err := uptime()
		return id, up, err
	}
	return func() { readUptime = uptime }
}

// RealIncus runs the real commands.
func RealIncus(g *authority.Gate) IncusRunner { return ExecIncus{gate: g} }

// SetHost replaces what the Warden knows about its host, and the executor.
func (w *Warden) SetHost(r hyper.Reader, c executor.Caller) {
	w.own.facts, w.own.hands.Caller = r, c
}
