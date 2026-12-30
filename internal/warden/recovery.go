package warden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/sensor"
)

// States of a recovery. The file of a guest exists from before its snapshot until its health is confirmed. While it
// exists, nothing else is done to the guest from here. The rules are in docs/architecture.md, "Snapshots and rollback".
const (
	Reserved   = "reserved"   // the snapshot is being made. The guest has no grant yet, so it has changed nothing
	Armed      = "armed"      // waits for the report of the guest
	Due        = "due"        // must be rolled back, as soon as nothing forbids it
	Restoring  = "restoring"  // Step tells how far it is
	Confirming = "confirming" // the guest says it is healthy, or was rolled back. Its next heartbeat must agree
	Frozen     = "frozen"     // nobody can tell what is right. A person decides
)

// Steps of Restoring. Each is on disk before it begins.
const (
	stepStop    = "stop"
	stepRestore = "restore"
	stepStart   = "start"
)

// Event is one change of a recovery.
type Event struct {
	Time  time.Time `json:"ts"`
	State string    `json:"state"`
	Why   string    `json:"why"`
}

// Recovery is what the Warden owes a guest.
type Recovery struct {
	ID         string `json:"id"` // in the journal
	RequestID  string `json:"request_id"`
	IncidentID string `json:"incident_id"`

	Instance        string    `json:"instance"`
	UUID            string    `json:"uuid"` // the guest itself, not only its name
	Location        string    `json:"location,omitempty"`
	Snapshot        string    `json:"snapshot"`
	SnapshotCreated time.Time `json:"snapshot_created"`

	State string `json:"state"`
	Step  string `json:"step,omitempty"`

	// Times since the start of the machine, which no change of the clock can move. Invalid after a reboot.
	Boot         string        `json:"boot"`
	ArmedAt      time.Duration `json:"armed_at"`
	Deadline     time.Duration `json:"deadline"`      // for the report of the guest
	RestoreUntil time.Duration `json:"restore_until"` // after it, a rollback needs a person
	ConfirmUntil time.Duration `json:"confirm_until,omitempty"`

	Beat       time.Time `json:"beat,omitempty"` // last heartbeat of the guest before Confirming or Blocked began
	Blocked    string    `json:"blocked,omitempty"`
	RolledBack bool      `json:"rolled_back,omitempty"`
	History    []Event   `json:"history"`
}

func recoveryPath(dir, instance string) string {
	return filepath.Join(dir, "recovery."+protocol.SanitizeToken(instance)+".json")
}

// The last recovery that has ended stays readable, for its answer and for people.
func lastPath(dir, instance string) string {
	return filepath.Join(dir, "recovered."+protocol.SanitizeToken(instance)+".json")
}

func readRecovery(path string) (*Recovery, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Recovery
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	if r.ID == "" || r.Instance == "" || !slices.Contains([]string{Reserved, Armed, Due, Restoring, Confirming, Frozen}, r.State) {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	return &r, nil
}

func writeRecovery(path string, r *Recovery) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return durable.Replace(path, append(data, '\n'), 0o600)
}

func (r *Recovery) to(state, why string) {
	r.State = state
	r.History = append(r.History, Event{time.Now().UTC(), state, why})
}

var errGone = errors.New("the recovery is not in this state any more")

// changeRecovery applies fn to the recovery of instance and writes it. Other programs wait. r is nil if there is none.
func changeRecovery(dir, instance string, fn func(r *Recovery) (*Recovery, error)) (*Recovery, error) {
	path := recoveryPath(dir, instance)
	free, err := durable.Lock(path)
	if err != nil {
		return nil, err
	}
	defer free()
	r, err := readRecovery(path)
	if err != nil {
		return nil, err
	}
	if r != nil && r.Instance != instance {
		return nil, fmt.Errorf("%s belongs to %s", path, r.Instance)
	}
	if r, err = fn(r); err != nil {
		return nil, err
	}
	return r, writeRecovery(path, r)
}

// closeRecovery ends it. The file moves in one step, so that it is never in both places or in none.
func closeRecovery(dir, instance, id, why string, from ...string) (*Recovery, error) {
	r, err := changeRecovery(dir, instance, func(r *Recovery) (*Recovery, error) {
		if r == nil || r.ID != id || !slices.Contains(from, r.State) {
			return nil, errGone
		}
		r.History = append(r.History, Event{time.Now().UTC(), "closed", why})
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	return r, os.Rename(recoveryPath(dir, instance), lastPath(dir, instance))
}

// ListRecoveries gives all open recoveries in dir. A file that cannot be read counts as frozen.
func ListRecoveries(dir string) (out []Recovery) {
	files, _ := filepath.Glob(filepath.Join(dir, "recovery.*.json"))
	for _, p := range files {
		r, err := readRecovery(p)
		if err != nil {
			name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "recovery."), ".json")
			r = &Recovery{Instance: name, State: Frozen, History: []Event{{State: Frozen, Why: err.Error()}}}
		}
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

// Resolve is the decision of a person about a frozen recovery, after they have brought the guest into order.
func Resolve(dir, instance, why string) (*Recovery, error) {
	r, err := readRecovery(recoveryPath(dir, instance))
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("no open recovery for %s", instance)
	}
	if r.State != Frozen {
		return nil, fmt.Errorf("the recovery of %s is %s. The Warden still works on it", instance, r.State)
	}
	if r, err = closeRecovery(dir, instance, r.ID, "operator: "+why, Frozen); err != nil {
		return nil, err
	}
	return r, journal.Open(journal.File(dir)).Add(r.record(journal.OK, "operator: "+why))
}

func (r *Recovery) record(result, detail string) journal.Record {
	return journal.Record{ID: r.ID, Result: result, Resource: "recovery." + r.Instance, Op: "recovery", Target: r.Instance,
		Purpose: "request " + r.RequestID + ", incident " + r.IncidentID, Detail: detail}
}

var readUptime = uptime // replaced in tests

// uptime gives the boot and the time since then. It has nothing to do with the clock.
func uptime() (boot string, up time.Duration, err error) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", 0, err
	}
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "", 0, err
	}
	first, _, _ := strings.Cut(string(data), " ")
	s, err := strconv.ParseFloat(first, 64)
	return strings.TrimSpace(string(id)), time.Duration(s * float64(time.Second)), err
}

// ---------------------------------------------------------------------------------------------------------------------

func (w *Warden) change(instance, id string, from []string, fn func(r *Recovery)) (*Recovery, error) {
	r, err := changeRecovery(w.dir, instance, func(r *Recovery) (*Recovery, error) {
		if r == nil || r.ID != id || !slices.Contains(from, r.State) {
			return nil, errGone
		}
		fn(r)
		return r, nil
	})
	if err != nil && !errors.Is(err, errGone) {
		log.Printf("rhizod warden: recovery of %s: %v", instance, err)
	}
	_ = w.flushMetrics()
	return r, err
}

func (w *Warden) note(r *Recovery, result, detail string) {
	log.Printf("rhizod warden: recovery of %s: %s: %s", r.Instance, result, detail)
	if w.nc.Connected() {
		_ = w.nc.PublishAudit(protocol.AuditEvent{Host: w.cfg.Host, Event: "warden_recovery", IncidentID: r.IncidentID,
			Unit: "incus:" + r.Instance, Action: "recovery", Result: result, Detail: detail})
	}
}

func (w *Warden) freeze(r *Recovery, why string) {
	now, err := w.change(r.Instance, r.ID, []string{Armed, Due, Restoring, Confirming}, func(r *Recovery) { r.to(Frozen, why) })
	if err != nil {
		return // the next round tries again
	}
	if err := w.leases.Journal().Add(now.record(journal.Unknown, why)); err != nil {
		log.Printf("rhizod warden: %v", err)
	}
	w.note(now, Frozen, why)
}

func (w *Warden) finish(r *Recovery, why string) {
	now, err := closeRecovery(w.dir, r.Instance, r.ID, why, r.State)
	if err != nil {
		log.Printf("rhizod warden: recovery of %s: %v", r.Instance, err)
		return
	}
	if err := w.leases.Journal().Add(now.record(journal.OK, why)); err != nil {
		log.Printf("rhizod warden: %v", err)
	}
	w.note(now, "closed", why)
	_ = w.flushMetrics()
}

// listenedSince tells whether a report of the guest would have been heard all the time since t.
func (w *Warden) listenedSince(t time.Duration) bool {
	w.checkListening()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.listening && w.listenFrom <= t
}

// checkListening notices every interruption, also one that is over.
func (w *Warden) checkListening() {
	n, up := w.nc.Conn().Stats().Reconnects, w.nc.Connected()
	_, now, err := w.uptime()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !up || err != nil || !w.subscribed {
		w.listening = false
	} else if !w.listening || n != w.reconnects {
		w.listening, w.reconnects, w.listenFrom = true, n, now
	}
}

// reportWindow is how long before the deadline the Warden must have listened. The guest repeats its report every
// ReportInterval until it has an answer.
func (r *Recovery) reportWindow() time.Duration {
	return min(3*ReportInterval, (r.Deadline-r.ArmedAt)/2)
}

// guestBeat gives the last heartbeat of a guest.
func (w *Warden) guestBeat(instance string) (protocol.Heartbeat, bool) {
	list, _ := w.nc.ListHeartbeats() // whatever is wrong with the heartbeat of another host says nothing about this one
	for _, hb := range list {
		if hb.Host == instance {
			return hb, true
		}
	}
	return protocol.Heartbeat{}, false
}

// wellSince tells whether the guest has reported to be healthy after its heartbeat t.
func (w *Warden) wellSince(instance string, t time.Time) bool {
	hb, ok := w.guestBeat(instance)
	return ok && hb.Healthy && hb.Timestamp.After(t)
}

func (w *Warden) lastBeat(instance string) time.Time {
	hb, _ := w.guestBeat(instance)
	return hb.Timestamp
}

// tendAll looks after every recovery on disk, also those of an earlier Warden.
func (w *Warden) tendAll(ctx context.Context) {
	if w.nc.Gate().Mode() != authority.Enforce {
		return // they stay as they are, and visible
	}
	w.checkListening()
	for _, r := range ListRecoveries(w.dir) {
		w.tend(ctx, r.Instance)
	}
}

// claim makes sure that only one goroutine works on a guest. false: somebody does.
func (w *Warden) claim(instance string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy[instance] || w.shuttingDown {
		return false
	}
	w.busy[instance] = true
	w.work.Add(1)
	return true
}

func (w *Warden) unclaim(instance string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.busy, instance)
	w.work.Done()
}

func (w *Warden) tend(ctx context.Context, instance string) {
	if !w.claim(instance) {
		w.again(ctx, instance, time.Second)
		return
	}
	go func() {
		next := w.advance(ctx, instance)
		w.unclaim(instance)
		if next > 0 {
			w.again(ctx, instance, next)
		}
	}()
}

func (w *Warden) again(ctx context.Context, instance string, in time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shuttingDown || ctx.Err() != nil {
		return
	}
	if t := w.timers[instance]; t != nil {
		t.Stop()
	}
	w.timers[instance] = time.AfterFunc(in, func() { w.tend(ctx, instance) })
}

// advance does what is to do for a guest now, and tells when to look again.
func (w *Warden) advance(ctx context.Context, instance string) (next time.Duration) {
	const soon = 2 * time.Second
	for ctx.Err() == nil {
		r, err := readRecovery(recoveryPath(w.dir, instance))
		if err != nil || r == nil || r.State == Frozen {
			return 0
		}
		if r.State == Reserved {
			// Its Warden ended before the grant. The lease waits until Incus has finished the snapshot.
			l, err := w.leases.Instance(w.cfg.Host, instance).Acquire(ctx, "close a request without a grant")
			if err != nil {
				return 10 * time.Second
			}
			l.Release()
			w.finish(r, "the Warden ended before the grant, so the guest has changed nothing")
			return 0
		}
		boot, now, err := w.uptime()
		if err != nil {
			return soon
		}
		if boot != r.Boot {
			w.freeze(r, "the hypervisor was restarted while the recovery was "+r.State+" "+r.Step)
			return 0
		}
		switch r.State {
		case Armed:
			if now < r.Deadline {
				return r.Deadline - now + 10*time.Millisecond
			}
			w.mu.Lock()
			doubt := w.doubt[instance] == r.RequestID
			w.mu.Unlock()
			if doubt {
				w.freeze(r, "a report of the guest could not be written down")
				return 0
			}
			if !w.listenedSince(r.Deadline - r.reportWindow()) {
				w.freeze(r, "no report from the guest, but the Warden did not listen all the time")
				return 0
			}
			w.due(r, "no healthy report before the deadline")
		case Due:
			if now >= r.RestoreUntil {
				w.freeze(r, "the permission to roll back has expired. Last obstacle: "+r.Blocked)
				return 0
			}
			if again := w.rollBack(ctx, r); again {
				return 5 * time.Second
			}
		case Restoring: // not by this Warden, because it would hold the claim
			switch r.Step {
			case stepStop:
				// The restore has not begun, and stopping twice does no harm.
				if _, err := w.change(instance, r.ID, []string{Restoring}, func(r *Recovery) {
					r.Step = ""
					r.to(Due, "the Warden ended before the restore began")
				}); err != nil {
					return soon
				}
			case stepStart:
				if again := w.startAgain(ctx, r); again {
					return 5 * time.Second
				}
			default:
				w.freeze(r, "the Warden ended during the restore, so nobody knows whether it is complete")
				return 0
			}
		case Confirming:
			if w.isRunning(ctx, r) && w.wellSince(instance, r.Beat) {
				ok, detail := w.probeOK(ctx, instance)
				if ok {
					why := "the guest is healthy, no rollback"
					if r.RolledBack {
						why = "the guest is healthy after the rollback to " + r.Snapshot
					}
					if detail != "" {
						why += " (" + detail + ")"
					}
					w.finish(r, why)
					return 0
				}
				if now >= r.ConfirmUntil {
					w.freeze(r, "external recovery probe did not pass in time: "+detail)
					return 0
				}
				return soon
			}
			if now >= r.ConfirmUntil {
				w.freeze(r, "no healthy heartbeat from the guest in time")
				return 0
			}
			return soon
		}
	}
	return 0
}

func (w *Warden) due(r *Recovery, why string) {
	if now, err := w.change(r.Instance, r.ID, []string{Armed}, func(r *Recovery) { r.to(Due, why) }); err == nil {
		w.note(now, Due, why)
	}
}

func (w *Warden) confirming(r *Recovery, up time.Duration) {
	r.ConfirmUntil = up + time.Duration(w.cfg.ConfirmSec)*time.Second
}

// probeOK checks the configured external HTTP(S) probe for instance from the hypervisor before closing Confirming.
// Guests without a recovery_probes entry pass immediately, preserving self-heartbeat confirmation.
func (w *Warden) probeOK(ctx context.Context, instance string) (bool, string) {
	rawURL := w.cfg.RecoveryProbes[instance]
	if rawURL == "" {
		return true, ""
	}
	var err error
	if w.probe != nil {
		err = w.probe(ctx, rawURL)
	} else {
		_, err = sensor.ProbeHTTP(ctx, rawURL, 3*time.Second)
	}
	w.mu.Lock()
	w.recoveryProbeOK[instance] = err == nil
	w.recoveryProbeAt[instance] = time.Now().UTC()
	w.mu.Unlock()
	if err != nil {
		return false, fmt.Sprintf("external probe %s failed: %v", rawURL, err)
	}
	return true, "external probe ok"
}

// find looks for the guest of r. It must be the same one, on the same machine.
func (w *Warden) find(ctx context.Context, r *Recovery) (*InstanceInfo, error) {
	list, err := w.runner.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Name == r.Instance {
			if !list[i].Complete() {
				return nil, fmt.Errorf("incus cannot describe %s at the moment", r.Instance)
			}
			if list[i].UUID() != r.UUID || list[i].Location != r.Location {
				return nil, fmt.Errorf("%w: another guest has the name %s now", errWrong, r.Instance)
			}
			return &list[i], nil
		}
	}
	return nil, fmt.Errorf("%w: %s is gone", errWrong, r.Instance)
}

func (w *Warden) isRunning(ctx context.Context, r *Recovery) bool {
	inst, err := w.find(ctx, r)
	return err == nil && strings.EqualFold(inst.Status, "running")
}

// errWrong is an obstacle that does not go away by itself.
var errWrong = errors.New("target")

// mayRestore checks everything again that a rollback depends on. The guest still runs.
func (w *Warden) mayRestore(ctx context.Context, r *Recovery) error {
	if !w.nc.Gate().Allow("restore", r.Instance) {
		return errors.New("no authority to restore")
	}
	if err := w.mayRollBack(r.Instance); err != nil {
		return fmt.Errorf("%w: %w", errWrong, err)
	}
	for _, host := range []string{w.cfg.Host, r.Instance} {
		if paused, reason, err := w.nc.IsPaused(ctx, host); paused || err != nil {
			return fmt.Errorf("paused/quorum=%s", reason)
		}
	}
	if w.runner.BackupActive(ctx) {
		return errors.New(w.cfg.BackupUnit + " active")
	}
	inst, err := w.find(ctx, r)
	if err != nil {
		return err
	}
	ours := slices.IndexFunc(inst.Snapshots, func(s SnapshotInfo) bool {
		return s.Name == r.Snapshot && s.CreatedAt.Equal(r.SnapshotCreated)
	})
	if ours < 0 {
		return fmt.Errorf("%w: snapshot %s is gone or was replaced", errWrong, r.Snapshot)
	}
	for _, s := range inst.Snapshots {
		// ZFS only goes back to the newest one. Found out later, the guest would be stopped already.
		if s.CreatedAt.After(r.SnapshotCreated) {
			return fmt.Errorf("%w: snapshot %s is newer than %s", errWrong, s.Name, r.Snapshot)
		}
	}
	// After a delay the guest can have recovered by itself. The last heartbeat of a stopped guest says nothing.
	if r.Blocked != "" && strings.EqualFold(inst.Status, "running") && w.wellSince(r.Instance, r.Beat) {
		return fmt.Errorf("%w: the guest reports to be healthy after the delay (%s)", errWrong, r.Blocked)
	}
	boot, now, err := w.uptime()
	if err != nil {
		return err
	}
	if boot != r.Boot || now >= r.RestoreUntil {
		return fmt.Errorf("%w: the permission to roll back has expired", errWrong)
	}
	return nil
}

// blocked keeps r and tells whether to try again.
func (w *Warden) blocked(r *Recovery, err error) (again bool) {
	if errors.Is(err, errWrong) {
		w.freeze(r, err.Error())
		return false
	}
	if errors.Is(err, errGone) {
		return true
	}
	why := err.Error()
	if r.Blocked == "" {
		w.mu.Lock()
		w.rollbacks["skipped"]++
		w.mu.Unlock()
		beat := w.lastBeat(r.Instance)
		if now, err := w.change(r.Instance, r.ID, []string{Due}, func(r *Recovery) {
			r.Blocked, r.Beat = why, beat
			r.to(Due, "blocked: "+why)
		}); err == nil {
			w.note(now, "blocked", why)
		}
	}
	return true
}

func (w *Warden) step(r *Recovery, from, step string) error {
	_, err := w.change(r.Instance, r.ID, []string{from}, func(r *Recovery) {
		r.Step = step
		r.to(Restoring, step)
	})
	return err
}

// rollBack goes back to the snapshot. again: something is in the way, try later.
func (w *Warden) rollBack(ctx context.Context, r *Recovery) (again bool) {
	// Before the lease, which can take the guest away from others.
	if err := w.mayRestore(ctx, r); err != nil {
		return w.blocked(r, err)
	}
	l, err := w.acquireForRollback(ctx, r.Instance)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		return w.blocked(r, err)
	}
	defer l.Release()

	// Detached from the daemon and from the lease: once begun, the work is finished in any case. A stopped guest is worse.
	rbCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	start := time.Now().UTC()
	logs := w.runner.CaptureLogs(rbCtx, r.Instance)
	begun := false
	beat := w.lastBeat(r.Instance)
	err = l.Act(rbCtx, "rollback", r.Instance, func(ctx context.Context) error {
		cur, err := readRecovery(recoveryPath(w.dir, r.Instance)) // the guest can have reported during the wait
		if err != nil {
			return err
		}
		if cur == nil || cur.ID != r.ID || cur.State != Due {
			return errGone
		}
		return w.mayRestore(ctx, cur)
	}, func(ctx context.Context) error {
		if err := w.step(r, Due, stepStop); err != nil {
			return err
		}
		begun = true
		if err := w.runner.StopInstance(ctx, r.Instance); err != nil {
			return fmt.Errorf("stop %s failed: %w", r.Instance, err)
		}
		if err := w.step(r, Restoring, stepRestore); err != nil {
			return err
		}
		if err := w.runner.RestoreSnapshot(ctx, r.Instance, r.Snapshot); err != nil {
			return fmt.Errorf("restore %s/%s failed: %w", r.Instance, r.Snapshot, err)
		}
		return w.start(ctx, r, beat)
	})
	if !begun {
		return w.blocked(r, err)
	}
	w.rolledBack(r, err, start, logs)
	return false
}

// start is the last step. The restore is complete.
func (w *Warden) start(ctx context.Context, r *Recovery, beat time.Time) error {
	if err := w.step(r, Restoring, stepStart); err != nil {
		return err
	}
	if err := w.runner.StartInstance(ctx, r.Instance); err != nil {
		return fmt.Errorf("start %s after restore failed: %w", r.Instance, err)
	}
	return w.restored(r, beat)
}

func (w *Warden) restored(r *Recovery, beat time.Time) error {
	_, up, err := w.uptime()
	if err != nil {
		return err
	}
	_, err = w.change(r.Instance, r.ID, []string{Restoring}, func(r *Recovery) {
		r.RolledBack, r.Step, r.Beat = true, "", beat
		w.confirming(r, up)
		r.to(Confirming, "rolled back, waiting for a healthy heartbeat")
	})
	return err
}

// startAgain continues after a crash between the end of the restore and the end of the start.
func (w *Warden) startAgain(ctx context.Context, r *Recovery) (again bool) {
	if _, now, err := w.uptime(); err != nil {
		return true
	} else if now >= r.RestoreUntil {
		w.freeze(r, "restored, but not started before the permission expired")
		return false
	}
	// The lease waits until Incus has finished what the last Warden asked for.
	l, err := w.leases.Instance(w.cfg.Host, r.Instance).AcquireOver(ctx, "start "+r.Instance+" after a rollback")
	if err != nil {
		return true
	}
	defer l.Release()
	inst, err := w.find(ctx, r)
	if errors.Is(err, errWrong) {
		w.freeze(r, err.Error())
		return false
	}
	if err != nil {
		return true
	}
	beat := w.lastBeat(r.Instance)
	if strings.EqualFold(inst.Status, "running") {
		return w.restored(r, beat) != nil
	}
	begun := false
	rbCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	err = l.Act(rbCtx, "start", r.Instance, func(ctx context.Context) error {
		return w.nc.MayAct(ctx, "start", r.Instance, w.cfg.Host, r.Instance)
	}, func(ctx context.Context) error {
		begun = true
		return w.start(ctx, r, beat)
	})
	if err != nil && begun {
		w.freeze(r, err.Error())
		return false
	}
	return err != nil
}
