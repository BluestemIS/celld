package selfcare

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// Results of an update that the host has carried out by itself.
const (
	Running    = "running"
	Checking   = "checking"   // installed, the check of the host is still open
	Restarting = "restarting" // the check went well, the host restarts. Then it is checked again
	OK         = "ok"         // the host is healthy and a new scan shows that the packages are there
	Failed     = "failed"     // the update itself failed, or left packages out
	Unhealthy  = "unhealthy"  // the services of the host did not come back
)

const (
	lastStart   = 45 * time.Minute // before the end of the window, no update starts any more
	restartRoom = 15 * time.Minute // before the end of the window, no restart begins any more
	restartWait = 6 * time.Minute  // the executor gives up after 5
	undoRoom    = 20 * time.Minute // for a restart and the check after it, before the Warden goes back to the snapshot
	owedFor     = 90 * time.Minute // then the Warden has decided without this host
	// The unit of the installer starts a new scan when the installer has ended (and stops one that runs). That comes before the
	// answer of the executor, and the time in a scan has whole seconds.
	scanLead = 10 * time.Second

	// In looks, one a minute.
	againAfter = 10 // after a refusal, for example because somebody else works on the host
	checkTime  = 30 // for the services and a new scan
	undoTime   = 10 // instead, if there is a snapshot to go back to
	steady     = 3  // in a row, in which everything is well
	maxLost    = 3  // requests without an answer that are open at the same time. Each is given up after owedFor
)

// UndoAfter is when the Warden goes back to the snapshot if it hears nothing. The executor waits 45 minutes at most for
// an update, and the check comes after it.
const UndoAfter = time.Hour

var bootTime = BootTime // changed in tests

// Owed is what the Warden waits for: whether it may forget the snapshot or must go back to it.
type Owed struct {
	Request string    `json:"request"`
	Healthy bool      `json:"healthy"`
	Detail  string    `json:"detail"`
	Until   time.Time `json:"until"`
	Lost    bool      `json:"lost,omitempty"` // the request had no answer, so perhaps the Warden never got it
}

// Attempt is the update of one night.
type Attempt struct {
	Night   string    `json:"night"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"` // of the installation
	Result  string    `json:"result"`
	Detail  string    `json:"detail,omitempty"`
	Planned []Package `json:"planned,omitempty"`
	Well    int       `json:"well,omitempty"`
	Unknown bool      `json:"unknown,omitempty"` // nobody saw the end of the installation, so only the scan can tell
	Clean   bool      `json:"clean,omitempty"`   // the installer has reported success
	Settled bool      `json:"settled,omitempty"` // it went wrong, and a person has put it right. The group need not wait
	Left    int       `json:"left,omitempty"`    // packages that it left out nevertheless, for example because of a lock. All else is well

	Failed    []string  `json:"failed,omitempty"`   // units that had failed before
	Wanted    time.Time `json:"wanted,omitzero"`    // since when a restart is due
	Asked     time.Time `json:"asked,omitzero"`     // when the executor was asked for it
	Restarted time.Time `json:"restarted,omitzero"` // when the host has started again
	Seen      time.Time `json:"seen,omitzero"`      // when the node was back

	Request     string `json:"request,omitempty"` // for a snapshot
	HasSnapshot bool   `json:"has_snapshot,omitempty"`

	Kernel string `json:"kernel,omitempty"` // that the restart is for. Only on a hypervisor
}

func (u *Attempt) open() bool {
	return u.Result == Running || u.Result == Checking || u.Result == Restarting
}

// InWindow reports whether t is inside the window. The executor asks it too, because it does not rely on the node.
func (c Config) InWindow(t time.Time) (bool, error) {
	if err := c.defaults(); err != nil {
		return false, err
	}
	start, end := c.window(t)
	return !t.Before(start) && t.Before(end), nil
}

// Begin reports whether the host should update itself now, and notes it as started. The caller must then call End. It
// looks at everything again: what was right in the evening can be wrong now.
func (k *Keeper) Begin(sit Situation, now time.Time) bool {
	if k == nil || !k.cfg.Act {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	start, end := k.cfg.window(now)
	last := end.Add(-lastStart)
	if k.cfg.Snapshot {
		last = end.Add(-UndoAfter) // whoever comes after the window makes snapshots too, and only the newest can be restored
	}
	if now.Before(start) || !now.Before(last) || now.Before(k.again) {
		return false
	}
	night := start.Format("2006-01-02")
	if k.st.Update != nil && k.st.Update.Night == night {
		return false // once a night, whatever came of it
	}
	k.again = now.Add(k.cfg.looks(1))
	sit = k.unsettled(sit)
	s, err := ReadScan(k.cfg.ScanFile)
	p := k.cfg.Decide(s, err, sit, now)
	if k.st.Plan == nil {
		k.st.Plan = &p // a host that is new has none from before the window
	}
	if o := k.st.Owed; o != nil && !o.Lost {
		p.Reasons, p.Decision = append(p.Reasons, "the Warden has not answered the last report"), Hold
	} else if n := len(k.st.Lost); o != nil && n+1 >= maxLost {
		p.Reasons, p.Decision = append(p.Reasons, fmt.Sprintf("the Warden has not answered %d requests for a snapshot", n+1)), Hold
	}
	if k.cfg.restarts() && sit.Blind != "" {
		// Later nobody could tell what the update has changed.
		p.Reasons, p.Decision = append(p.Reasons, sit.Blind), Hold
	}
	k.sees(s, err)
	boot, berr := k.cfg.boot()
	restart := k.cfg.restarts() && k.cfg.restartDay(now) && s.Reboot && !k.st.InVain && berr == nil && s.At.After(boot) && now.Before(end.Add(-restartRoom))
	if p.Decision != Update || len(p.Updates) == 0 && !restart || len(p.After) > 0 {
		if w := summary(p); p.Decision != None && w != k.waits {
			k.waits = w
			k.tell(sit.Host, "selfcare_update", "waits", w)
		}
		return false
	}
	old := k.st.Update
	k.st.Update = &Attempt{Night: night, Started: now, Result: Running, Planned: p.Updates, Failed: sit.Failed}
	if k.cfg.Snapshot {
		k.st.Update.Request = protocol.NewIncidentID()
	}
	if err := k.save(); err != nil {
		// Without the note, a restarted node would update again and again.
		k.st.Update = old
		k.tell(sit.Host, "selfcare_update", "waits", "cannot save the state: "+err.Error())
		return false
	}
	k.last = old
	k.tell(sit.Host, "selfcare_update", "started", summary(p))
	return true
}

// How the request for an update ended.
type End int

const (
	Installed End = iota
	Broken        // the installation reported an error
	NoAnswer      // it may still be running
	Refused       // nothing has happened, so it may be tried again
)

// End notes how the installation went. err is nil only for Installed.
func (k *Keeper) End(host string, end End, err error, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.st.Update
	if u == nil || u.Result != Running {
		return
	}
	if end == Refused {
		if u.Request != "" {
			// The Warden may have a snapshot although its answer got lost, and would go back to it. If it has never heard of
			// the request, it does not answer the reports either. So the next request does not wait for that: the Warden
			// refuses it as long as it has a snapshot for an earlier one.
			k.owe(Owed{Request: u.Request, Healthy: true, Detail: "nothing was installed", Until: now.Add(owedFor), Lost: !u.HasSnapshot})
		}
		// Nothing has happened, so the result of the last night still stands.
		k.st.Update, k.again = k.last, now.Add(k.cfg.looks(againAfter))
		k.tell(host, "selfcare_update", "refused", err.Error())
	} else {
		u.Ended, u.Result = now, Checking
		u.Unknown, u.Clean = end == NoAnswer, end == Installed
		if len(u.Planned) == 0 {
			u.Result, u.Wanted = Restarting, now
		}
		if err != nil {
			u.Detail = err.Error() // the check goes on: half an update can hurt too
		}
	}
	k.keep()
}

// check closes the update of the night once the host has shown how it is.
func (k *Keeper) check(sit Situation, now time.Time) {
	u := k.st.Update
	if u != nil && u.Result == Restarting {
		k.awaitRestart(sit, now)
	}
	if u == nil || u.Result != Checking {
		return
	}
	s, err := ReadScan(k.cfg.ScanFile)
	since := u.Ended
	if u.Restarted.After(since) {
		since = u.Restarted
	}
	began := since
	if since.Equal(u.Ended) {
		began = since.Add(-scanLead)
	}
	fresh := err == nil && s.OK && s.At.After(since) && s.after(began)
	k.sees(s, err)
	ill := sit.Holds
	sick := sit.Sick
	if !u.Restarted.IsZero() {
		if sit.Blind != "" {
			sick, ill = true, append([]string{sit.Blind}, ill...)
		}
		if n := newOnes(u.Failed, sit.Failed); len(n) > 0 {
			sick, ill = true, append([]string{"failed since the restart: " + names(n)}, ill...)
		}
	}
	if !sick {
		u.Well++
	} else {
		u.Well = 0
	}
	limit := checkTime
	if u.HasSnapshot {
		limit = undoTime
	}
	from := u.Ended
	if !u.Restarted.IsZero() {
		from = u.Seen
	}
	late := now.Sub(from) > k.cfg.looks(limit)
	if late && !fresh && u.Restarted.IsZero() && err == nil && s.OK && s.At.After(since) && len(s.left(u.Planned)) == 0 {
		fresh = true // it had begun before the end, and no other came. But only what is installed is no longer pending
	}
	if !late && (u.Well < steady || !fresh) {
		return
	}
	var left []string
	if fresh {
		left = s.left(u.Planned)
	}
	if u.Unknown && len(left) > 0 && !late {
		return // it may still be at work
	}
	if !u.Restarted.IsZero() && s.Reboot && !late {
		return // the clock may have been wrong when it scanned. Another scan comes
	}
	var said []string
	if u.Detail != "" {
		said = append(said, u.Detail)
	}
	result := OK
	switch {
	case u.Well < steady:
		result = Unhealthy
		said = append(said, strings.Join(ill, "; "))
	case !fresh:
		result = Failed
		said = append(said, "no new package scan, nobody knows what is installed")
	case u.Detail != "" && !u.Unknown && u.Restarted.IsZero() || len(left) > 0: // after a restart it says what was installed
		result = Failed
	}
	if fresh && len(u.Planned) > 0 && (u.Restarted.IsZero() || len(left) > 0) {
		n := fmt.Sprintf("%d of %d installed", len(u.Planned)-len(left), len(u.Planned))
		if len(left) > 0 {
			n += "; not installed: " + names(left)
		}
		if !strings.Contains(u.Detail, n) { // from before the restart
			said = append(said, n)
		}
	}
	// What an installer leaves out although it reports success does not fit or is locked, and the rest is whole. After an
	// error, or if nobody knows, half an update is no state to stay in. One that installed nothing has changed nothing.
	u.Left = 0
	if result == Failed && fresh && u.Clean {
		u.Left = len(left)
	}
	done := result == OK || u.Left > 0
	good := done || result == Failed && fresh && len(left) == len(u.Planned)
	if !u.Restarted.IsZero() {
		said = append(said, "the host has restarted")
		if good && s.Reboot {
			// It would restart every night, so it stops that. Going back to the snapshot would not help.
			k.st.InVain, u.Left = true, 0
			result, said = Failed, append(said, "but the scan still asks for a restart")
		}
	} else if fresh && s.Reboot {
		if done && k.cfg.restarts() && k.st.InVain {
			said = append(said, "the last restart did not help")
		} else if done && k.cfg.restarts() && !k.cfg.restartDay(now) {
			said = append(said, k.cfg.otherDay())
		} else if done && k.cfg.restarts() {
			if k.timeToRestart(u, now) {
				u.Result, u.Detail, u.Wanted = Restarting, strings.Join(said, "; "), now
				k.tell(sit.Host, "selfcare_update", Restarting, u.Detail)
				k.keep()
				return
			}
			said = append(said, "no time is left to restart")
		}
		said = append(said, needsRestart)
	}
	k.finish(sit.Host, result, good, said, now)
}

const needsRestart = "a restart of the host is needed"

// finish notes the result of the night, and what the Warden must know.
func (k *Keeper) finish(host, result string, good bool, said []string, now time.Time) {
	u := k.st.Update
	if u.HasSnapshot {
		if !good {
			said = append(said, "the host goes back to its snapshot")
		}
		k.owe(Owed{Request: u.Request, Healthy: good, Detail: strings.Join(said, "; "), Until: now.Add(owedFor)})
	}
	if !good {
		u.Left = 0
	}
	u.Result, u.Detail = result, strings.Join(said, "; ")
	k.remember(u, now)
	k.noteWrong(u, good, now)
	k.tell(host, "selfcare_update", u.Result, u.Detail)
	k.keep()
}

func newOnes(before, now []string) (l []string) {
	for _, u := range now {
		if !slices.Contains(before, u) {
			l = append(l, u)
		}
	}
	return l
}

func (k *Keeper) timeToRestart(u *Attempt, now time.Time) bool {
	_, end := k.cfg.window(u.Started)
	return now.Before(end.Add(-restartRoom)) && (!u.HasSnapshot || now.Sub(u.Started) < UndoAfter-undoRoom)
}

// awaitRestart sees whether the host has restarted since that was due, and ends the wait if it does not.
func (k *Keeper) awaitRestart(sit Situation, now time.Time) {
	u := k.st.Update
	boot, err := k.cfg.boot()
	switch {
	case err == nil && boot.After(u.Wanted): // whoever did it
		u.Result, u.Restarted, u.Seen, u.Well = Checking, boot, now, 0
		k.tell(sit.Host, "selfcare_update", "restarted", u.Detail)
		k.keep()
	case !u.Asked.IsZero():
		if now.Sub(u.Asked) > k.cfg.restartWait() {
			// Perhaps half of it is down already.
			k.finish(sit.Host, Failed, false, u.said("the host did not restart"), now)
		}
	case !k.cfg.restarts() || !k.timeToRestart(u, now) || now.Sub(u.Wanted) >= k.cfg.looks(k.cfg.patience()):
		why := k.waits
		if len(sit.Holds) > 0 {
			why = strings.Join(sit.Holds, "; ")
		}
		if sit.Sick {
			k.finish(sit.Host, Unhealthy, false, u.said(why), now)
			return
		}
		// What is installed works. The maintenance restarts the host later.
		result := OK
		if u.Left > 0 {
			result = Failed
		}
		k.finish(sit.Host, result, true, u.said("not restarted: "+why, needsRestart), now)
	}
}

func (u *Attempt) said(more ...string) []string {
	if u.Detail == "" {
		return more
	}
	return append([]string{u.Detail}, more...)
}

// RestartNow reports whether the host should ask for its restart now, and notes that it has. The caller must then call
// NotRestarted if the answer is no. It waits for a look first, so that the others and the monitoring know before the host
// is gone.
func (k *Keeper) RestartNow(sit Situation, now time.Time) bool {
	if k == nil || !k.cfg.restarts() {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	u := k.st.Update
	if u == nil || u.Result != Restarting || !u.Asked.IsZero() || now.Before(k.again) || now.Sub(u.Wanted) < k.cfg.looks(k.cfg.notice()) {
		return false
	}
	if len(sit.Holds) > 0 || sit.Blind != "" {
		k.waits = strings.Join(append(sit.Holds[:len(sit.Holds):len(sit.Holds)], sit.Blind), "; ")
		return false
	}
	if len(sit.Stay) > 0 {
		k.waits = strings.Join(sit.Stay, "; ")
		return false
	}
	u.Asked, u.Kernel = now, sit.Next
	if err := k.save(); err != nil {
		u.Asked = time.Time{} // without the note nobody would check the host afterwards
		k.waits = "cannot save the state: " + err.Error()
		return false
	}
	return true
}

// NotRestarted notes that the request was refused, so nothing has happened. It is made again for a while.
// The boot time tells if it has restarted after all.
func (k *Keeper) NotRestarted(host string, err error, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if u := k.st.Update; u != nil && u.Result == Restarting {
		u.Asked, k.again, k.waits = time.Time{}, now.Add(k.cfg.looks(1)), err.Error()
		k.tell(host, "selfcare_update", "restart_refused", err.Error())
		k.keep()
	}
}

// Installs reports whether the running update has packages. Without any, only a restart is due.
func (k *Keeper) Installs() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.st.Update != nil && len(k.st.Update.Planned) > 0
}

// sees forgets that a restart was in vain as soon as a scan asks for none.
func (k *Keeper) sees(s Scan, err error) {
	if err == nil && s.OK && s.hasRebooted && !s.Reboot {
		k.st.InVain = false
	}
}

// Request gives the request for the snapshot that the running update needs first, or "".
func (k *Keeper) Request() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.st.Update == nil {
		return ""
	}
	return k.st.Update.Request
}

// HasSnapshot notes that the Warden has one. Without the note on disk a restarted node would take itself for rolled back.
func (k *Keeper) HasSnapshot() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.st.Update == nil || k.st.Update.Result != Running {
		return errors.New("no update is running")
	}
	k.st.Update.HasSnapshot = true
	k.st.Owed, k.st.Lost = nil, nil // it makes none while an earlier one is open, so it waits for no other report
	return k.save()
}

func (k *Keeper) owe(o Owed) {
	if k.st.Owed != nil {
		k.st.Lost = append(k.st.Lost, *k.st.Owed)
	}
	k.st.Owed = &o
}

// drop ends the reports for which fn is true.
func (k *Keeper) drop(fn func(Owed) bool) {
	n := len(k.st.Lost)
	k.st.Lost = slices.DeleteFunc(k.st.Lost, fn)
	gone := k.st.Owed != nil && fn(*k.st.Owed)
	if gone {
		k.st.Owed = nil
		if i := len(k.st.Lost) - 1; i >= 0 {
			o := k.st.Lost[i]
			k.st.Owed, k.st.Lost = &o, k.st.Lost[:i]
		}
	}
	if gone || len(k.st.Lost) != n {
		k.keep()
	}
}

// Owes gives the reports that the Warden may wait for, the newest last.
func (k *Keeper) Owes(now time.Time) []Owed {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.drop(func(o Owed) bool {
		if !now.After(o.Until) {
			return false
		}
		k.tell("", "selfcare_update", "unheard", "the Warden never answered the report for "+o.Request)
		return true
	})
	if k.st.Owed == nil {
		return nil
	}
	return append(slices.Clone(k.st.Lost), *k.st.Owed)
}

// Answered ends the reports for a request.
func (k *Keeper) Answered(request string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.drop(func(o Owed) bool { return o.Request == request })
}
