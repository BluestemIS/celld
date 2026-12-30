// Package budget counts restarts and repair sessions on disk. The limits hold across a restart of rhizod, a crash
// and a reboot, and for all programs of a host together. What cannot be counted is not done.
package budget

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

// DefaultFile is shared by the Node and the Warden of a host.
const DefaultFile = "/var/lib/rhizod/budgets.json"

// forget is the age at which times are dropped that no charge asks for any more.
const forget = 7 * 24 * time.Hour

// ErrUncounted means that the budget cannot be used at all, not that a limit is reached.
var ErrUncounted = errors.New("budget cannot be counted")

// Charge is one use of a limit: at most Max in Window, and at least Gap apart. Zero means no such limit.
type Charge struct {
	Key         string
	Max         int
	Window, Gap time.Duration
}

// Restart is the charge for a restart of unit. All programs of a host count under the same key.
func Restart(unit string, perHour int, gap time.Duration) Charge {
	return Charge{Key: "restart/" + unit, Max: perHour, Window: time.Hour, Gap: gap}
}

// uses holds the times of each key in nanoseconds, oldest first.
type uses map[string][]int64

// Ledger is safe for parallel use. A nil Ledger refuses everything.
type Ledger struct {
	path string
	now  func() time.Time

	mu   sync.Mutex
	mem  uses // in case the file is lost while this program runs
	fail error
}

// Open does not read the file yet, so that a damaged file stops the actions and not the program.
func Open(path string) *Ledger {
	if path == "" {
		path = DefaultFile
	}
	return &Ledger{path: path, now: time.Now, mem: uses{}}
}

// Check tells whether Spend would succeed now. It counts nothing.
func (l *Ledger) Check(charges ...Charge) error { return l.do(false, charges) }

// Spend counts all charges, or none of them if one is refused. They are on disk when it returns, so call it right
// before the action. An action that fails or never happens stays counted.
func (l *Ledger) Spend(charges ...Charge) error { return l.do(true, charges) }

func (l *Ledger) do(spend bool, charges []Charge) error {
	if l == nil {
		return fmt.Errorf("%w: no budget is set up", ErrUncounted)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	refused, err := l.locked(spend, charges)
	if err = l.note(err); err != nil {
		return err
	}
	return refused
}

// note keeps the result for Metrics, and logs a failure once.
func (l *Ledger) note(err error) error {
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrUncounted, err)
		if l.fail == nil || l.fail.Error() != err.Error() {
			log.Printf("rhizod: %v", err)
		}
	}
	l.fail = err
	return err
}

// probe tells whether the budget can be counted. It changes nothing unless counting has failed before: then only
// writing the same content again shows that it works.
func (l *Ledger) probe() error {
	if err := durable.Writable(l.path, l.path+".lock"); err != nil {
		return err
	}
	if _, err := l.load(); err != nil {
		return err
	}
	if l.fail != nil {
		_, err := l.locked(true, nil)
		return err
	}
	return nil
}

func (l *Ledger) locked(spend bool, charges []Charge) (refused, err error) {
	if err := durable.Writable(l.path, l.path+".lock"); err != nil { // also for Check, which would not notice
		return nil, err
	}
	unlock, err := durable.Lock(l.path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	u, err := l.load()
	if err != nil {
		return nil, err
	}
	now := l.now()
	changed := u.settle(now)
	for _, c := range charges {
		if refused = u.check(c, now); refused != nil {
			break
		}
	}
	if spend && refused == nil {
		for _, c := range charges {
			u.add(c, now)
		}
		changed = true
	}
	if changed {
		data, err := json.Marshal(u)
		if err != nil {
			return nil, err
		}
		if err := durable.Replace(l.path, append(data, '\n'), 0o600); err != nil {
			return nil, err
		}
	}
	l.mem = u
	return refused, nil
}

// load reads the file and adds what this program knows and the file does not.
func (l *Ledger) load() (uses, error) {
	u := uses{}
	data, err := os.ReadFile(l.path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &u); err != nil || u == nil {
			return nil, fmt.Errorf("%s is damaged, move it away to start a new one (%v)", l.path, err)
		}
	}
	for key, times := range l.mem {
		for _, t := range times {
			if !slices.Contains(u[key], t) {
				u[key] = append(u[key], t)
			}
		}
	}
	for _, times := range u {
		slices.Sort(times)
	}
	return u, nil
}

// settle moves times from the future to now. They come from a clock that was ahead. They still count, but not
// until the date they claim. It reports whether there were any.
func (u uses) settle(now time.Time) (changed bool) {
	for _, times := range u {
		latest := now.UnixNano()
		for i := len(times) - 1; i >= 0; i-- {
			if times[i] > latest {
				times[i], changed = latest, true
			}
			latest = times[i] - 1 // each use keeps its own time
		}
	}
	return changed
}

func (u uses) check(c Charge, now time.Time) error {
	times := u[c.Key]
	if n := len(times); c.Gap > 0 && n > 0 && now.Sub(time.Unix(0, times[n-1])) < c.Gap {
		return fmt.Errorf("%s: cooldown (%s) active", c.Key, c.Gap)
	}
	if c.Max > 0 && len(since(times, now.Add(-c.Window))) >= c.Max {
		return fmt.Errorf("%s: limit (%d in %s) reached", c.Key, c.Max, c.Window)
	}
	return nil
}

func (u uses) add(c Charge, now time.Time) {
	u[c.Key] = since(u[c.Key], now.Add(-c.Window))
	t := now.UnixNano()
	for slices.Contains(u[c.Key], t) { // each use has its own time
		t++
	}
	u[c.Key] = append(u[c.Key], t)
	for key, times := range u {
		if n := len(times); n == 0 || (key != c.Key && now.Sub(time.Unix(0, times[n-1])) > forget) {
			delete(u, key)
		}
	}
}

func since(times []int64, from time.Time) []int64 {
	i := 0
	for i < len(times) && times[i] <= from.UnixNano() {
		i++
	}
	return times[i:]
}

// Metrics reports whether the budget can be counted, also when nobody has asked for it. If not, nothing is restarted.
func (l *Ledger) Metrics(role string) string {
	ok := 0
	if l != nil {
		l.mu.Lock()
		if l.note(l.probe()) == nil {
			ok = 1
		}
		l.mu.Unlock()
	}
	return fmt.Sprintf("# HELP rhizod_budget_usable 0 if restarts cannot be counted, which stops them.\n# TYPE rhizod_budget_usable gauge\nrhizod_budget_usable{role=%q} %d\n", role, ok)
}
