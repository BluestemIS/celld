package warden

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/hyper"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

// OwnUpdate lets the hypervisor look after itself. The Warden decides, and rhizod-execd acts after it has looked again.
type OwnUpdate struct {
	Mode           string `yaml:"mode"`            // plan | packages | restart
	ExecutorSocket string `yaml:"executor_socket"` // needed for packages and restart
	ListFile       string `yaml:"list_file"`       // the guests that must run again after a restart
}

// Modes of OwnUpdate. Each does what the one before does, and more.
const (
	PlanOnly = "plan"     // says what it would do and what is in the way
	Packages = "packages" // installs updates
	Restart  = "restart"  // and restarts the hypervisor if they need it
)

// restartSoon is much less than a hypervisor may take to go down. An error before that means that it does not.
const restartSoon = 4 * time.Minute

// own is what the Warden knows about its own host.
type own struct {
	OwnUpdate
	facts hyper.Reader
	hands executor.Hands

	mu     sync.Mutex
	seen   bool
	read   hyper.Facts
	ill    []hyper.Reason
	before []hyper.Reason // against a restart now
}

// newOwn checks the settings. A mistake in them must be seen at once and not on the day of the restart.
func newOwn(cfg *Config, mode authority.Mode) (*own, error) {
	c := cfg.OwnUpdate
	if c == nil {
		return nil, nil
	}
	s := &cfg.SelfCare
	bad := func(format string, a ...any) (*own, error) {
		return nil, fmt.Errorf("own_update: "+format, a...)
	}
	switch {
	case c.Mode != PlanOnly && c.Mode != Packages && c.Mode != Restart:
		return bad("mode %q is not %s, %s or %s", c.Mode, PlanOnly, Packages, Restart)
	case s.ScanFile == "" || s.StateFile == "":
		return bad("needs self_care with scan_file and state_file")
	case len(s.Group) < 2 || !slices.Contains(s.Group, cfg.Host):
		return bad("self_care.group must name %s and the other hypervisor", cfg.Host)
	case c.Mode != PlanOnly && (c.ExecutorSocket == "" || mode != authority.Enforce):
		return bad("mode %s needs executor_socket and a Warden that enforces", c.Mode)
	case c.Mode == Restart && (c.ListFile == "" || len(s.RestartDays) == 0):
		return bad("mode %s needs list_file and self_care.restart_days", c.Mode)
	case s.Snapshot:
		return bad("nobody can put a hypervisor back to a snapshot")
	}
	s.Hypervisor, s.Act, s.Restart = true, c.Mode != PlanOnly, c.Mode == Restart
	if selfcare.New(*s, nil) == nil {
		return bad("self_care is wrong (window or restart_days)")
	}
	// It exists only once the Warden has worked on a guest. Without it nobody could tell that no recovery is open.
	if err := os.MkdirAll(lease.DirFor(cfg.BudgetFile), 0o700); err != nil {
		return bad("%w", err)
	}
	o := &own{OwnUpdate: *c, facts: hyper.NewSystem(cfg.BackupUnit), hands: executor.Hands{Host: cfg.Host, Hypervisor: true}}
	if c.Mode != PlanOnly {
		o.hands.Caller = executor.NewClient(c.ExecutorSocket)
	}
	return o, nil
}

func (o *own) well() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.ill) == 0
}

func (w *Warden) view() hyper.View {
	return hyper.Look(w.nc, w.cfg.Host, w.cfg.ReplicaPrefix, w.dir, w.cfg.SelfCare.Group)
}

// lookAtHost adds to the situation what only a hypervisor knows about itself.
func (w *Warden) lookAtHost(ctx context.Context, sit *selfcare.Situation, now time.Time) {
	o := w.own
	f, v := o.facts.Read(ctx), w.view()
	ill, before := hyper.Ill(f, v), hyper.Before(f, v, now)
	o.mu.Lock()
	was := hyper.Texts(o.before)
	o.seen, o.read, o.ill, o.before = true, f, ill, before
	o.mu.Unlock()
	if is := hyper.Texts(before); !slices.Equal(was, is) {
		if len(is) == 0 {
			is = []string{"nothing"}
		}
		log.Printf("rhizod warden: against a restart of %s now: %s", w.cfg.Host, strings.Join(is, "; "))
	}

	if len(ill) > 0 {
		sit.Sick = true
		sit.Holds = append(sit.Holds, hyper.Texts(ill)...)
	}
	sit.Failed, sit.Next = f.Failed, f.Next
	if len(f.Unknown) > 0 {
		sit.Blind = "cannot read " + strings.Join(f.Unknown, "; ")
	}
	sit.Stay = hyper.Texts(before)
	if o.Mode != Restart {
		return
	}

	list, err := hyper.LoadList(o.ListFile)
	if err == nil && list.BootID != f.BootID && f.BootID != "" {
		w.letGo(&list) // guests must be able to help themselves now
	}
	switch w.care.Phase() {
	case selfcare.Due:
		// Also if a person restarts the host now. restartHost writes the final one.
		if len(f.Unknown) == 0 && v.BeatsErr == nil {
			if err := hyper.NewList(f, v, now).Save(o.ListFile); err != nil {
				sit.Stay = append(sit.Stay, "cannot save the list of the guests: "+err.Error())
			}
		}
	case selfcare.Back:
		if r := hyper.After(f, v, list, err, now); len(r) > 0 {
			sit.Sick = true
			sit.Holds = append(hyper.Texts(r), sit.Holds...)
		}
	}
}

// changeHost begins what is due. Everything it does goes through the executor.
func (w *Warden) changeHost(ctx context.Context, sit selfcare.Situation, now time.Time) {
	if w.own.Mode == PlanOnly || w.nc.Gate().Mode() != authority.Enforce {
		return
	}
	if w.own.Mode == Restart && w.nc.Gate().Allow(executor.OpRestartHost, "host") && w.care.RestartNow(sit, now) {
		w.work.Add(1)
		go func() {
			defer w.work.Done()
			w.restartHost(ctx)
		}()
	}
	// New programs of Incus or ZFS in the middle of a copy or a scrub would hurt it.
	w.own.mu.Lock()
	busy := hyper.Busy(w.own.read)
	w.own.mu.Unlock()
	sit.Holds = append(slices.Clone(sit.Holds), busy...)
	if w.nc.Gate().Allow(executor.OpUpdatePackages, executor.UpdateUnit) && w.care.Begin(sit, now) {
		w.work.Add(1)
		go func() {
			defer w.work.Done()
			w.installUpdates(ctx)
		}()
	}
}

// orEnd does not wait for the executor when the Warden stops: that can take as long as the shutdown of the host.
func orEnd(ctx context.Context, ask func(context.Context) error) error {
	done := make(chan error, 1)
	go func() { done <- ask(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Warden) installUpdates(ctx context.Context) {
	var err error
	if w.care.Installs() {
		err = orEnd(ctx, w.own.hands.Update)
	}
	if ctx.Err() != nil {
		return // the installation goes on, and the next Warden finds out how it was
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
	w.care.End(w.cfg.Host, end, err, time.Now())
}

// restartHost takes the leases on all guests, writes down which of them run, and asks the executor. The Warden that starts
// afterwards sees what has become of it.
func (w *Warden) restartHost(ctx context.Context) {
	o, began := w.own, time.Now()
	var held []*lease.Lease
	stay := func(err error) {
		for _, l := range held {
			l.Release()
		}
		w.care.NotRestarted(w.cfg.Host, err, time.Now())
	}
	ids := map[string]string{}
	for _, g := range w.view().Names(o.facts.Read(ctx)) {
		l, err := w.leases.Instance(w.cfg.Host, g).For(hyper.LeaseTime).Acquire(ctx, hyper.Purpose)
		if err != nil {
			stay(err)
			return
		}
		held, ids[g] = append(held, l), l.ID()
	}
	// With the leases no guest begins anything, so what is right now stays right.
	f, v := o.facts.Read(ctx), w.view()
	if r := hyper.Before(f, v, time.Now()); len(r) > 0 {
		stay(errors.New(strings.Join(hyper.Texts(r), "; ")))
		return
	}
	list := hyper.NewList(f, v, time.Now())
	list.Leases = ids
	if err := list.Save(o.ListFile); err != nil {
		stay(fmt.Errorf("cannot save the list of the guests: %w", err))
		return
	}
	err := orEnd(ctx, o.hands.RestartHost)
	var no *executor.Denied
	var dial *net.OpError
	switch {
	case ctx.Err() == nil && (errors.As(err, &no) || errors.As(err, &dial) && dial.Op == "dial"),
		ctx.Err() == nil && err != nil && !errors.Is(err, executor.ErrNoAnswer) && time.Since(began) < restartSoon:
		stay(err)
	default:
		// The host goes down, or nobody knows. The records stay for their term and nobody renews them.
		for _, l := range held {
			l.Abandon()
		}
		if ctx.Err() == nil && err != nil && time.Since(began) < restartSoon {
			w.care.NotRestarted(w.cfg.Host, err, time.Now())
		}
	}
}

// letGo ends the leases from before the restart.
func (w *Warden) letGo(l *hyper.List) {
	if len(l.Leases) == 0 || w.nc.Gate().Mode() != authority.Enforce {
		return
	}
	for g, id := range l.Leases {
		if err := w.leases.Instance(w.cfg.Host, g).LetGo(id); err != nil {
			log.Printf("rhizod warden: %v", err)
			return // the next look tries again
		}
	}
	l.Leases = nil
	if err := l.Save(w.own.ListFile); err != nil {
		log.Printf("rhizod warden: %v", err)
	}
}

// machine is for the other hypervisor. nil without own_update, and until the host has been read.
func (w *Warden) machine() *protocol.Machine {
	if w.own == nil {
		return nil
	}
	o := w.own
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.seen {
		return nil
	}
	v := hyper.View{Host: w.cfg.Host, Replica: w.cfg.ReplicaPrefix}
	m := &protocol.Machine{Kernel: o.read.Kernel, Next: o.read.Next, Guests: v.Running(o.read), Busy: hyper.Busy(o.read),
		Asked: w.care.Phase() == selfcare.Asked}
	if b := w.care.Unsettled(); b != nil {
		m.Bad = &b.Target
	}
	return m
}

func (w *Warden) ownMetrics() string {
	if w.own == nil {
		return ""
	}
	o := w.own
	o.mu.Lock()
	defer o.mu.Unlock()
	var b strings.Builder
	b.WriteString("# HELP rhizod_warden_own_update_mode What the hypervisor may do with itself.\n# TYPE rhizod_warden_own_update_mode gauge\n")
	for _, m := range []string{PlanOnly, Packages, Restart} {
		fmt.Fprintf(&b, "rhizod_warden_own_update_mode{mode=%q} %d\n", m, boolGauge(m == o.Mode))
	}
	kind := ""
	if u := w.care.Unsettled(); u != nil {
		kind = map[bool]string{true: "restart", false: "update"}[u.Restart]
	}
	b.WriteString("# HELP rhizod_warden_own_update_bad 1 if the last own update or restart of the hypervisor went wrong and nobody has settled it.\n# TYPE rhizod_warden_own_update_bad gauge\n")
	for _, k := range []string{"restart", "update"} {
		fmt.Fprintf(&b, "rhizod_warden_own_update_bad{kind=%q} %d\n", k, boolGauge(k == kind))
	}
	if !o.seen {
		return b.String()
	}
	b.WriteString("# HELP rhizod_warden_restart_blocked Reasons why the hypervisor may not restart now.\n# TYPE rhizod_warden_restart_blocked gauge\n")
	for _, c := range hyper.Codes() {
		n := 0
		for _, r := range o.before {
			if r.Code == c {
				n++
			}
		}
		fmt.Fprintf(&b, "rhizod_warden_restart_blocked{code=%q} %d\n", c, n)
	}
	return b.String()
}
