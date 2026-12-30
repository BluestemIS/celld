// Package lease lets one worker at a time change a resource.
//
// The mesh record says who may work. It is written only over the version that the writer has seen, so nobody removes or
// replaces the state of a later owner. It lapses when others have seen it unchanged for its whole term on their own
// clocks. The clocks of two hosts are never compared.
//
// A record alone cannot stop a worker that hangs and wakes up later. So everything that changes the resource goes through
// Act, which holds a lock on the host, asks the brokers again, and refuses an epoch that has been replaced. Work with an
// unknown end stays noted on disk, and the next owner starts only after the system has settled.
package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

var (
	ErrBusy      = errors.New("somebody else works on it")
	ErrLost      = errors.New("the lease is lost")
	ErrUnsettled = errors.New("earlier work has not settled")
	// ErrConflict is what a Store returns when the record is no longer at the expected revision.
	ErrConflict = errors.New("the record has changed")
)

// Store keeps the records. Reads must come from the leader: a replica can lag behind.
type Store interface {
	ReadLease(name string) (data []byte, rev uint64, err error) // no record: nil data
	WriteLease(name string, data []byte, rev uint64) (uint64, error)
}

// Work is what was started on a resource.
type Work struct {
	ID      string    `json:"id"`
	Epoch   uint64    `json:"epoch"`
	Purpose string    `json:"purpose,omitempty"`
	Op      string    `json:"op"`
	Target  string    `json:"target"`
	Since   time.Time `json:"since"`
}

const (
	defaultTTL = 30 * time.Second
	// oldTTL covers records of releases without a term in the record. They used one minute.
	oldTTL = time.Minute
	// maxTTL limits what others believe. A hypervisor that restarts uses most of it.
	maxTTL = 30 * time.Minute
	// downTTL is how long the others wait for a host that is restarting.
	downTTL = 5 * time.Minute
)

// DirFor is the directory next to the file that counts the restarts. Everything that works on a host shares both.
func DirFor(budgetFile string) string {
	if budgetFile == "" {
		budgetFile = budget.DefaultFile
	}
	return filepath.Join(filepath.Dir(budgetFile), "fence")
}

// Host is the resource of everything that runs in a host. Instance is a guest or an app, seen from its hypervisor.
// Both can restart or replace the same services, so each is the peer of the other.
func (m *Manager) Host(host, hypervisor string) *Resource {
	if hypervisor == "" {
		return m.Resource(hostName(host))
	}
	return m.Resource(hostName(host), instanceName(hypervisor, host))
}

func (m *Manager) Instance(hypervisor, instance string) *Resource {
	return m.Resource(instanceName(hypervisor, instance), hostName(instance))
}

func hostName(host string) string { return "host." + protocol.SanitizeToken(host) }
func instanceName(hypervisor, instance string) string {
	return "warden." + protocol.SanitizeToken(hypervisor) + "." + protocol.SanitizeToken(instance)
}

type Config struct {
	Owner string
	Dir   string // on the host that carries out the work, shared by all its programs
	TTL   time.Duration
	// Settled returns the state of the target when nothing of the work is still running and the resource is usable.
	// Without it, work with an unknown end blocks the resource.
	Settled func(ctx context.Context, w Work) (state string, err error)
}

type Manager struct {
	store Store
	log   *journal.Journal
	cfg   Config
	now   func() time.Time

	mu   sync.Mutex
	seen map[string]sight
}

type sight struct {
	rev   uint64
	since time.Time
}

func NewManager(st Store, cfg Config) *Manager {
	if cfg.TTL <= 0 {
		cfg.TTL = defaultTTL
	}
	return &Manager{store: st, log: journal.Open(journal.File(cfg.Dir)), cfg: cfg, now: time.Now, seen: map[string]sight{}}
}

// Resource is something that one worker at a time may change. Peers are the names under which others work on the same
// thing, for example the hypervisor on a guest. Each side takes its own name and then looks at the other one.
type Resource struct {
	m     *Manager
	name  string
	peers []string
	ttl   time.Duration // instead of the one of the manager
}

// Down is the resource of a host that is about to restart. The others of group must not be at work, and the record stays
// for long enough that nobody of them takes the restart for its end. Everybody writes first and reads then, so of two
// hosts that begin at once at least one sees the other.
func (m *Manager) Down(host, hypervisor string, group []string) *Resource {
	r := m.Host(host, hypervisor)
	for _, h := range group {
		if h != host {
			r.peers = append(r.peers, hostName(h))
		}
	}
	r.ttl = downTTL
	return r
}

// For gives a resource whose leases have the term ttl.
func (r *Resource) For(ttl time.Duration) *Resource {
	c := *r
	c.ttl = ttl
	return &c
}

// Also gives a resource with the hosts as further peers.
func (r *Resource) Also(hosts ...string) *Resource {
	c := *r
	c.peers = slices.Clone(r.peers)
	for _, h := range hosts {
		if n := hostName(h); n != r.name && !slices.Contains(c.peers, n) {
			c.peers = append(c.peers, n)
		}
	}
	return &c
}

// OnInstance reads who works on a guest from its hypervisor. held: the record counts, as for everybody who wants the lease.
func (m *Manager) OnInstance(hypervisor, instance string) (rec protocol.LeaseRecord, held bool, err error) {
	return m.look(instanceName(hypervisor, instance))
}

// OnHost reads who works in a host.
func (m *Manager) OnHost(host string) (rec protocol.LeaseRecord, held bool, err error) {
	return m.look(hostName(host))
}

func (m *Manager) look(name string) (protocol.LeaseRecord, bool, error) {
	data, rev, err := m.store.ReadLease(name)
	if err != nil {
		return protocol.LeaseRecord{}, false, fmt.Errorf("lease %s: %w", name, err)
	}
	held, rec := m.held(name, data, rev)
	return rec, held, nil
}

func (m *Manager) Resource(name string, peers ...string) *Resource {
	return &Resource{m: m, name: name, peers: peers}
}

// since is the time that has passed on the monotonic clock or on the wall clock, whichever is more. The monotonic clock
// stands still while a machine is suspended.
func (m *Manager) since(t time.Time) time.Duration {
	n := m.now()
	return max(n.Sub(t), n.Round(0).Sub(t.Round(0)))
}

// held tells whether the record still counts. A record that was never seen before counts for its whole term.
func (m *Manager) held(name string, data []byte, rev uint64) (bool, protocol.LeaseRecord) {
	var rec protocol.LeaseRecord
	if len(data) == 0 {
		return false, rec
	}
	bad := json.Unmarshal(data, &rec) != nil
	if !bad && rec.Released {
		return false, rec
	}
	ttl := rec.TTL
	if bad || ttl <= 0 {
		ttl = oldTTL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.seen[name]
	if !ok || s.rev != rev {
		m.seen[name] = sight{rev, m.now()}
		return true, rec
	}
	// Only the monotonic clock: a step of the wall clock must not end the term of somebody else.
	return m.now().Sub(s.since) < min(ttl, maxTTL), rec
}

// Lease is the right to work on a resource until Release, or until Context ends because the lease is lost.
type Lease struct {
	m      *Manager
	name   string
	ctx    context.Context
	cancel context.CancelCauseFunc
	stop   chan struct{}
	done   chan struct{}

	mu       sync.Mutex // one write at a time
	rec      protocol.LeaseRecord
	rev      uint64
	from     time.Time // start of the last confirmed write
	expire   *time.Timer
	released bool
}

// Acquire takes the resource or returns ErrBusy at once. After the crash of an owner the first calls return ErrBusy too,
// until the term has passed.
func (r *Resource) Acquire(ctx context.Context, purpose string) (*Lease, error) {
	return r.acquire(ctx, purpose, true)
}

// AcquireOver ignores the peers. It is for work that ends the work of the peers, like stopping their guest.
func (r *Resource) AcquireOver(ctx context.Context, purpose string) (*Lease, error) {
	return r.acquire(ctx, purpose, false)
}

func (r *Resource) acquire(ctx context.Context, purpose string, peers bool) (*Lease, error) {
	if r == nil {
		return nil, errors.New("no lease manager")
	}
	m := r.m
	local, err := m.readFence(r.name)
	if err != nil {
		return nil, err
	}
	data, rev, err := m.store.ReadLease(r.name)
	if err != nil {
		return nil, fmt.Errorf("lease %s: %w", r.name, err)
	}
	held, old := m.held(r.name, data, rev)
	if held {
		return nil, fmt.Errorf("lease %s: %w: %s (%s)", r.name, ErrBusy, old.Owner, old.Purpose)
	}
	ttl := r.ttl
	if ttl <= 0 {
		ttl = m.cfg.TTL
	}
	l := &Lease{m: m, name: r.name, rev: rev, stop: make(chan struct{}), done: make(chan struct{}),
		rec: protocol.LeaseRecord{Owner: m.cfg.Owner, ID: protocol.NewIncidentID(), TTL: ttl, Purpose: purpose,
			// The host remembers the epoch too, in case the brokers have lost their data.
			Epoch: max(old.Epoch, local.Epoch) + 1}}
	l.ctx, l.cancel = context.WithCancelCause(ctx)
	if err := l.write(); err != nil {
		l.cancel(err)
		if errors.Is(err, ErrConflict) {
			err = ErrBusy
		}
		return nil, fmt.Errorf("lease %s: %w", r.name, err)
	}
	go l.keep(l.stop)
	if peers {
		// Both sides write first and read then, so at least one of them sees the other.
		for _, p := range r.peers {
			data, rev, err := m.store.ReadLease(p)
			if err == nil {
				if held, other := m.held(p, data, rev); held {
					err = fmt.Errorf("%w: %s (%s)", ErrBusy, other.Owner, other.Purpose)
				}
			}
			if err != nil {
				l.Release()
				return nil, fmt.Errorf("lease %s: %w", p, err)
			}
		}
	}
	if err := l.admit(ctx); err != nil {
		l.Release()
		return nil, err
	}
	return l, nil
}

// Context ends when the lease is lost or released. Without a lease it has ended already.
func (l *Lease) Context() context.Context {
	if l == nil {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	return l.ctx
}

// ID names this acquisition, for LetGo after a restart.
func (l *Lease) ID() string { return l.rec.ID }

// Epoch is higher than that of every earlier owner.
func (l *Lease) Epoch() uint64 { return l.rec.Epoch }

// term is how long the owner relies on a confirmed write. It ends before the term that others wait for.
func (l *Lease) term() time.Duration { return l.rec.TTL * 9 / 10 }

// write confirms the lease. The caller holds mu, except in acquire.
func (l *Lease) write() error {
	from := l.m.now()
	rec := l.rec
	rec.ExpiresAt = from.Add(rec.TTL).UTC()
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	rev, err := l.m.store.WriteLease(l.name, data, l.rev)
	if err != nil {
		return err
	}
	l.rev, l.from = rev, from
	if left := l.term() - l.m.since(from); l.expire == nil {
		l.expire = time.AfterFunc(left, l.checkTerm)
	} else {
		l.expire.Reset(left)
	}
	return nil
}

func (l *Lease) checkTerm() { l.cancel(fmt.Errorf("%w: not confirmed in time", ErrLost)) }

// Confirm asks the brokers whether the lease still counts, and starts a new term.
func (l *Lease) Confirm() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() == nil && l.m.since(l.from) >= l.term() {
		l.checkTerm()
	}
	if l.ctx.Err() != nil {
		return context.Cause(l.ctx)
	}
	err := l.write()
	if errors.Is(err, ErrConflict) {
		// An earlier write of this lease can have arrived although its answer was lost.
		if err = l.adopt(); err == nil {
			err = l.write()
		}
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrLost) {
			l.cancel(ErrLost)
			return ErrLost
		}
	}
	if err != nil {
		return fmt.Errorf("lease %s not confirmed: %w", l.name, err)
	}
	return nil
}

// adopt takes over the revision of the record if it is still the one of this lease. It does not lengthen the term.
func (l *Lease) adopt() error {
	data, rev, err := l.m.store.ReadLease(l.name)
	if err != nil {
		return err
	}
	var rec protocol.LeaseRecord
	if json.Unmarshal(data, &rec) != nil || rec.ID != l.rec.ID || rec.Released {
		return ErrLost
	}
	l.rev = rev
	return nil
}

func (l *Lease) keep(stop <-chan struct{}) {
	defer close(l.done)
	t := time.NewTicker(l.rec.TTL / 3)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-l.ctx.Done():
			return
		case <-t.C:
			if err := l.Confirm(); err != nil && l.ctx.Err() == nil {
				log.Printf("rhizod: %v", err)
			}
		}
	}
}

// Abandon ends the work and leaves the record, which lapses after its term. It is for a host that goes down: until then the
// others must not take it for free.
func (l *Lease) Abandon() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.end("the host goes down")
}

func (l *Lease) end(why string) bool {
	if l.released {
		return false
	}
	l.released = true
	close(l.stop)
	l.expire.Stop()
	l.cancel(errors.New(why))
	return true
}

// Reclaim releases a record that this host has left behind itself, so that nobody waits for its term. over tells whether
// the work that is still open is over for certain, for example because the host has restarted since.
func (r *Resource) Reclaim(over func(Work) bool) error {
	m := r.m
	free, err := durable.TryLock(m.path(r.name))
	if errors.Is(err, durable.ErrLocked) {
		return nil // somebody is at work
	}
	if err != nil {
		return err
	}
	defer free()
	f, err := m.readFence(r.name)
	if err != nil || f.Open == nil || !over(*f.Open) {
		return err
	}
	data, rev, err := m.store.ReadLease(r.name)
	if err != nil {
		return err
	}
	var rec protocol.LeaseRecord
	if json.Unmarshal(data, &rec) != nil || rec.ID != f.ID || rec.Released {
		return nil
	}
	rec.Released, rec.ExpiresAt = true, m.now().UTC()
	if data, err = json.Marshal(rec); err != nil {
		return err
	}
	_, err = m.store.WriteLease(r.name, data, rev)
	return err
}

// LetGo releases the record of an earlier acquisition of this host, which has kept its id. It leaves any other alone.
func (r *Resource) LetGo(id string) error {
	data, rev, err := r.m.store.ReadLease(r.name)
	if err != nil {
		return fmt.Errorf("lease %s: %w", r.name, err)
	}
	var rec protocol.LeaseRecord
	if id == "" || json.Unmarshal(data, &rec) != nil || rec.ID != id || rec.Released {
		return nil
	}
	rec.Released, rec.ExpiresAt = true, r.m.now().UTC()
	if data, err = json.Marshal(rec); err != nil {
		return err
	}
	if _, err = r.m.store.WriteLease(r.name, data, rev); errors.Is(err, ErrConflict) {
		return nil // somebody else has it now
	}
	return err
}

// Release gives the resource back. It leaves the record of a later owner alone. The record itself stays, with its epoch.
func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.end("the lease was released") {
		return
	}
	rec := l.rec
	rec.Released, rec.ExpiresAt = true, l.m.now().UTC()
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, err = l.m.store.WriteLease(l.name, data, l.rev)
	if errors.Is(err, ErrConflict) && l.adopt() == nil {
		_, err = l.m.store.WriteLease(l.name, data, l.rev)
	}
	if err != nil && !errors.Is(err, ErrConflict) {
		log.Printf("rhizod: lease %s not released, it lapses in %s: %v", l.name, l.rec.TTL, err)
	}
}

// fence is what the host remembers about a resource.
type fence struct {
	Epoch uint64 `json:"epoch"`
	ID    string `json:"id"`
	Open  *Work  `json:"open,omitempty"` // started, end unknown
}

func (m *Manager) path(name string) string {
	// The names have only safe characters after KeyLease.
	return filepath.Join(m.cfg.Dir, protocol.KeyLease(name)+".json")
}

func (m *Manager) readFence(name string) (fence, error) {
	var f fence
	data, err := os.ReadFile(m.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	if err != nil {
		return f, fmt.Errorf("lease %s: %s is not readable: %w", name, m.path(name), err)
	}
	return f, nil
}

func (m *Manager) writeFence(name string, f fence) error {
	data, err := json.Marshal(f)
	if err == nil {
		err = durable.Replace(m.path(name), data, 0o600)
	}
	if err != nil {
		return fmt.Errorf("lease %s: %w", name, err)
	}
	return nil
}

// admit makes this epoch the only one that may work on this host.
func (l *Lease) admit(ctx context.Context) error {
	free, err := durable.TryLock(l.m.path(l.name))
	if errors.Is(err, durable.ErrLocked) {
		return fmt.Errorf("lease %s: %w: an earlier owner is still at work", l.name, ErrBusy)
	}
	if err != nil {
		return fmt.Errorf("lease %s: %w", l.name, err)
	}
	defer free()
	f, err := l.m.readFence(l.name)
	if err != nil {
		return err
	}
	if f.Epoch >= l.rec.Epoch {
		return fmt.Errorf("lease %s: %w: epoch %d was replaced by %d", l.name, ErrLost, l.rec.Epoch, f.Epoch)
	}
	if err := l.settle(ctx, f); err != nil {
		return err
	}
	return l.m.writeFence(l.name, fence{Epoch: l.rec.Epoch, ID: l.rec.ID})
}

func (l *Lease) settle(ctx context.Context, f fence) error {
	if f.Open == nil {
		return nil
	}
	started, ended, err := l.m.log.Status(f.Open.ID)
	if err != nil {
		return err
	}
	if ended {
		return nil
	}
	state, err := "", errors.New("nobody can tell")
	if l.m.cfg.Settled != nil {
		state, err = l.m.cfg.Settled(ctx, *f.Open)
	}
	if err != nil {
		return fmt.Errorf("lease %s: %w: %s %s since %s: %w", l.name, ErrUnsettled, f.Open.Op, f.Open.Target,
			f.Open.Since.Format(time.RFC3339), err)
	}
	if !started {
		// The crash came between the two notes and nothing began, or somebody has moved the journal away in the middle of
		// the work. So systemd was asked, but there is no record to close.
		log.Printf("rhizod: %s %s is open but not in the journal. Nothing of it runs now: %s", f.Open.Op, f.Open.Target, state)
		return nil
	}
	log.Printf("rhizod: %s %s was broken off at an earlier time and has settled: %s", f.Open.Op, f.Open.Target, state)
	return l.m.record(l.name, *f.Open, journal.Settled, state)
}

func (m *Manager) record(resource string, w Work, result, detail string) error {
	return m.log.Add(journal.Record{ID: w.ID, Result: result, Resource: resource, Epoch: w.Epoch, Op: w.Op, Target: w.Target,
		Purpose: w.Purpose, Detail: detail})
}

// Journal has the records of all changes on this host.
func (m *Manager) Journal() *journal.Journal { return m.log }

// open gives the resources with work whose end is unknown or that is under way. prefix is "host." or "warden.": only the
// program that works on a resource can judge it.
func (m *Manager) open(prefix string) (names []string) {
	files, _ := filepath.Glob(filepath.Join(m.cfg.Dir, "lease."+prefix+"*.json"))
	for _, p := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "lease."), ".json")
		if f, err := m.readFence(name); err != nil || f.Open != nil {
			names = append(names, name)
		}
	}
	return names
}

// Reconcile closes work that a crash has left behind, as soon as it has settled. It repeats nothing: whoever looks after
// the resource decides again from the state that it finds. Work under way keeps its lease and is not touched.
func (m *Manager) Reconcile(ctx context.Context, prefix string) {
	for _, name := range m.open(prefix) {
		l, err := m.Resource(name).Acquire(ctx, "look after a crash")
		if err != nil && !errors.Is(err, ErrBusy) {
			log.Printf("rhizod: %v", err)
		}
		l.Release()
	}
}

// Metrics covers the journal too.
func (m *Manager) Metrics(role, prefix string) string {
	return m.log.Metrics(role) + fmt.Sprintf("# HELP rhizod_actions_open Changes under way, or with an unknown end that nobody could settle yet.\n"+
		"# TYPE rhizod_actions_open gauge\nrhizod_actions_open{role=%q} %d\n", role, len(m.open(prefix)))
}

// Act carries out one change. allowed is the last check before do, with the resource locked. If ctx ends while do runs,
// nobody knows how far the change got, and it stays noted as open. Give Context() for work that may be broken off when
// the lease is lost, and another context for work that has to be finished once it has begun.
func (l *Lease) Act(ctx context.Context, op, target string, allowed, do func(context.Context) error) error {
	if l == nil {
		return errors.New("no lease")
	}
	free, err := durable.TryLock(l.m.path(l.name))
	if errors.Is(err, durable.ErrLocked) {
		return fmt.Errorf("lease %s: %w", l.name, ErrBusy)
	}
	if err != nil {
		return fmt.Errorf("lease %s: %w", l.name, err)
	}
	defer free()
	f, err := l.m.readFence(l.name)
	if err != nil {
		return err
	}
	if f.Epoch != l.rec.Epoch || f.ID != l.rec.ID {
		l.cancel(ErrLost)
		return fmt.Errorf("lease %s: %w: this host works for epoch %d, not %d", l.name, ErrLost, f.Epoch, l.rec.Epoch)
	}
	if err := l.settle(ctx, f); err != nil {
		return err
	}
	if err := l.m.log.Ready(); err != nil {
		return err // before allowed, which counts the change
	}
	if allowed != nil {
		if err := allowed(ctx); err != nil {
			return err
		}
	}
	w := Work{ID: protocol.NewIncidentID(), Epoch: l.rec.Epoch, Purpose: l.rec.Purpose, Op: op, Target: target, Since: l.m.now().UTC()}
	f.Open = &w
	if err := l.m.writeFence(l.name, f); err != nil {
		return err
	}
	if err := l.m.record(l.name, w, journal.Started, ""); err != nil {
		f.Open = nil
		return errors.Join(err, l.m.writeFence(l.name, f))
	}
	// Last, because everything before it can take long. Nobody else can start now while this host holds the lock.
	err = l.Confirm()
	if err == nil {
		err = ctx.Err()
	}
	result, detail := journal.NotStarted, ""
	if err == nil {
		if err = do(ctx); ctx.Err() != nil {
			err = errors.Join(err, context.Cause(ctx))
			result = journal.Unknown
		} else if result = journal.OK; err != nil {
			result = journal.Failed
		}
	}
	if err != nil {
		detail = err.Error()
	}
	// If the end cannot be recorded, the note on the resource stays and the next owner looks at the state.
	if rerr := l.m.record(l.name, w, result, detail); rerr != nil {
		log.Printf("rhizod: end of %s %s (%s) not recorded: %v", op, target, result, rerr)
		return err
	}
	if result == journal.Unknown {
		return err
	}
	f.Open = nil
	if ferr := l.m.writeFence(l.name, f); ferr != nil {
		log.Printf("rhizod: %v", ferr) // the journal knows the end
	}
	return err
}
