package selfcare

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// What is different on a hypervisor: it restarts on fixed days, may take long to go down, waits longer for its turn, and
// after a restart that went wrong it does nothing more by itself until a person has settled that.

const (
	// slowRestart is longer than the executor of a hypervisor waits for the host to go down (hyper.DownTime).
	slowRestart = 22 * time.Minute
	slowTurn    = 30 // looks, for the other hypervisor and the guests
)

// Bad is an update or a restart that went wrong. The other hypervisor hears of it, and does not do the same.
type Bad struct {
	protocol.Target
	At      time.Time `json:"at"`
	Restart bool      `json:"restart,omitempty"` // it had asked for its restart, or had restarted
}

func (b *Bad) text() string {
	what := "own update"
	if b.Restart {
		what = "restart"
	}
	return fmt.Sprintf("The %s of %s went wrong and is not settled: %s\n", what, b.At.Local().Format("Mon Jan 2 15:04"), b.Detail)
}

func checkDays(days []string) error {
	for _, d := range days {
		if !slices.ContainsFunc(weekdays, func(w string) bool { return strings.EqualFold(w, d) }) {
			return fmt.Errorf("restart_days: %q is no day of the week", d)
		}
	}
	return nil
}

var weekdays = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

func (c Config) restartDay(t time.Time) bool {
	return len(c.RestartDays) == 0 ||
		slices.ContainsFunc(c.RestartDays, func(d string) bool { return strings.EqualFold(d, weekdays[t.Local().Weekday()]) })
}

// RestartDay reports whether the host may restart itself on the day of t. The executor asks it too.
func (c Config) RestartDay(t time.Time) (bool, error) {
	return c.restartDay(t), checkDays(c.RestartDays)
}

func (c Config) otherDay() string {
	return "but this host restarts itself only on " + strings.ToLower(strings.Join(c.RestartDays, ", "))
}

func (c Config) boot() (time.Time, error) {
	if c.Boot != nil {
		return c.Boot()
	}
	return bootTime()
}

func (c Config) restartWait() time.Duration {
	if c.Hypervisor {
		return slowRestart
	}
	return restartWait
}

// notice is how many looks the host shows that it restarts before it asks for it. A watchdog on another host that asks
// about once a minute whether this one means to go down must not miss it.
func (c Config) notice() int {
	if c.Hypervisor {
		return 2
	}
	return 1
}

func (c Config) patience() int {
	if c.Hypervisor {
		return slowTurn
	}
	return againAfter
}

// alsoBad names a package that this host would install and with which the other one went wrong.
func alsoBad(l []Package, m *protocol.Machine) string {
	if m == nil || m.Bad == nil {
		return ""
	}
	for _, p := range l {
		if n := p.Name + " " + p.To; slices.Contains(m.Bad.Packages, n) {
			return n
		}
	}
	return ""
}

// remember keeps what went wrong for longer than the result of the night. A later good update ends it, but nothing except
// a person ends a restart that went wrong.
func (k *Keeper) remember(u *Attempt, now time.Time) {
	if !k.cfg.Hypervisor {
		return
	}
	if u.Result == OK || u.Left > 0 { // the packages that are in did no harm
		if k.st.Bad != nil && !k.st.Bad.Restart {
			k.st.Bad = nil
		}
		return
	}
	b := &Bad{At: now, Restart: !u.Asked.IsZero() || !u.Restarted.IsZero()}
	b.Kernel, b.Detail = u.Kernel, u.Detail
	for _, p := range u.Planned {
		b.Packages = append(b.Packages, p.Name+" "+p.To)
	}
	k.st.Bad = b
}

// unsettled adds a reason to hold as long as nobody has looked at the last bad restart.
func (k *Keeper) unsettled(sit Situation) Situation {
	if b := k.st.Bad; b != nil && b.Restart {
		sit.Holds = append(sit.Holds[:len(sit.Holds):len(sit.Holds)], "the restart of "+b.At.Local().Format("Jan 2")+" went wrong and nobody has settled it (rhizod care -settled)")
	}
	return sit
}

func (c Config) settledFile() string { return c.StateFile + ".settled" }

// Settle notes that a person has brought the host into order after a bad update or restart. The running program reads it,
// on a guest without the rights of root.
func (c Config) Settle(why string) error {
	if c.StateFile == "" || strings.TrimSpace(why) == "" {
		return errors.New("needs a state_file and a word on what was done")
	}
	err := os.WriteFile(c.settledFile(), []byte(why+"\n"), 0o644)
	return errors.Join(err, os.Chmod(c.settledFile(), 0o644)) // whatever the umask is
}

func (k *Keeper) settle(host string) {
	if k.cfg.StateFile == "" {
		return
	}
	why, err := os.ReadFile(k.cfg.settledFile())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		k.tell(host, "selfcare_settled", "refused", err.Error())
		return
	}
	// First the file: if it stayed, it would settle the next one too.
	if err := os.Remove(k.cfg.settledFile()); err != nil {
		k.tell(host, "selfcare_settled", "refused", err.Error())
		return
	}
	u := k.st.Update
	wrong := u != nil && !u.open() && u.Result != OK && !u.Settled
	if wrong {
		u.Settled = true // or the group would hear of it until the next plan, which is made after the window
	}
	if wrong || k.st.Bad != nil || k.st.Wrong != nil {
		k.st.Bad, k.st.Wrong, k.st.InVain = nil, nil, false
		k.keep()
		k.tell(host, "selfcare_settled", "ok", strings.TrimSpace(string(why)))
	}
}

// Unsettled gives what went wrong on this hypervisor and is not settled, or nil.
func (k *Keeper) Unsettled() *Bad {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.st.Bad == nil {
		return nil
	}
	b := *k.st.Bad
	return &b
}

// Phase tells how far the restart of the running attempt is.
type Phase int

const (
	NoRestart Phase = iota
	Due             // the host shows that it restarts, and has not asked the executor yet
	Asked           // it can go down at any moment
	Back            // it has restarted and is being checked
)

func (k *Keeper) Phase() Phase {
	if k == nil {
		return NoRestart
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.st.Update
	switch {
	case u == nil:
	case u.Result == Restarting:
		// The program that starts again after the restart has not looked yet.
		if boot, err := k.cfg.boot(); err == nil && boot.After(u.Wanted) {
			return Back
		}
		if u.Asked.IsZero() {
			return Due
		}
		return Asked
	case u.Result == Checking && !u.Restarted.IsZero():
		return Back
	}
	return NoRestart
}
