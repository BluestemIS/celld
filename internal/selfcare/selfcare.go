// Package selfcare lets a host plan its own updates and says when it may install them. There is no code here that
// installs, restarts or runs anything: the node asks the executor. Each morning it compares its plan with what happened.
package selfcare

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// Decisions of a plan.
const (
	None   = "none"   // nothing to install or restart
	Update = "update" // would act in the next window
	Hold   = "hold"   // would not act, see the reasons
)

const (
	peerStale = 2 * time.Minute
	maxList   = 12 // names in a message; the state file has all
)

// Config of the self_care section. Without a scan file the feature is off.
type Config struct {
	ScanFile      string `yaml:"scan_file"`
	StateFile     string `yaml:"state_file"`
	WindowStart   string `yaml:"window_start"` // local time, default 01:00
	WindowEnd     string `yaml:"window_end"`   // default 06:00
	MaxScanAgeMin int    `yaml:"max_scan_age_min"`
	NeverRestart  bool   `yaml:"never_restart"`
	Act           bool   `yaml:"act"`      // install the updates in the window
	Restart       bool   `yaml:"restart"`  // with act: restart the host afterwards if the scan says that it needs it
	Snapshot      bool   `yaml:"snapshot"` // only after the Warden has a snapshot, which it goes back to if the update goes wrong
	LookSec       int    `yaml:"look_sec"` // between two looks at everything, default a minute. Shorter in tests
	// Group lists hosts that must not be down together, in the order of their turns, this host included.
	Group []string `yaml:"group"`
	// RestartDays are the days of the week on which the host may restart itself, for example [tuesday]. Empty: every day.
	// Packages may be installed on any day.
	RestartDays []string `yaml:"restart_days"`

	// Hypervisor is set by the Warden, never by the settings (hypervisor.go).
	Hypervisor bool                      `yaml:"-"`
	Boot       func() (time.Time, error) `yaml:"-"` // when the host has started. In tests
}

// Situation is what the host knows besides its packages.
type Situation struct {
	Host string
	Sick bool // the services of the host are not well
	// Only asked for if the host may restart itself:
	Failed  []string // systemd units that have failed
	Blind   string   // why nobody knows that, or what is wrong with the brokers of the mesh
	Holds   []string // reasons of the caller: paused, own service unhealthy, armed rollback
	Peers   []protocol.Heartbeat
	PeerErr error
	// Only from a hypervisor:
	Stay []string // reasons not to restart now, which say nothing about the health of the host
	Next string   // the kernel that starts next
}

// Plan is what the host would do.
type Plan struct {
	At       time.Time `json:"at"`
	ScanAt   time.Time `json:"scan_at"`
	Decision string    `json:"decision"`
	Reasons  []string  `json:"reasons,omitempty"`
	Updates  []Package `json:"updates,omitempty"`
	Held     int       `json:"held,omitempty"`
	Restart  bool      `json:"restart"`
	Why      string    `json:"restart_reason,omitempty"`
	After    []string  `json:"after,omitempty"` // peers whose turn is first
	Start    time.Time `json:"window_start"`
}

// Review compares the last plan before a window with the first scan after it.
type Review struct {
	Night       string    `json:"night"` // date of the window
	At          time.Time `json:"at"`
	Agrees      bool      `json:"agrees"`
	Differences []string  `json:"differences,omitempty"`
	Installed   int       `json:"installed"`
	Planned     int       `json:"planned"`
}

type state struct {
	Plan   *Plan    `json:"plan,omitempty"`
	Review *Review  `json:"review,omitempty"`
	Update *Attempt `json:"update,omitempty"`
	Owed   *Owed    `json:"owed,omitempty"`            // the newest, in the form that older releases read
	Lost   []Owed   `json:"lost,omitempty"`            // those before it, all for requests without an answer
	InVain bool     `json:"restart_in_vain,omitempty"` // a scan asked for a restart, and still does after it
	Bad    *Bad     `json:"bad,omitempty"`             // only on a hypervisor
	Wrong  *Wrong   `json:"wrong,omitempty"`           // everywhere else
}

// Packages whose update makes the maintenance restart a host: the list of dnf needs-restarting, and the packages that
// set the Debian flag. A container has no kernel or firmware of its own.
var (
	restartCore   = regexp.MustCompile(`^(glibc|systemd|dbus|dbus-broker|dbus-daemon)$`)
	restartKernel = regexp.MustCompile(`^(kernel|kernel-core|kernel-rt|linux-firmware|microcode_ctl|linux-image-.*|FreeBSD|FreeBSD-kernel.*)$`)
)

func (c *Config) defaults() error {
	if c.WindowStart == "" {
		c.WindowStart = "01:00"
	}
	if c.WindowEnd == "" {
		c.WindowEnd = "06:00"
	}
	if c.MaxScanAgeMin <= 0 {
		c.MaxScanAgeMin = 180
	}
	if c.LookSec <= 0 {
		c.LookSec = 60
	}
	a, err1 := time.Parse("15:04", c.WindowStart)
	b, err2 := time.Parse("15:04", c.WindowEnd)
	if err1 != nil || err2 != nil || !a.Before(b) {
		return fmt.Errorf("window %q to %q: need HH:MM on one day, start before end", c.WindowStart, c.WindowEnd)
	}
	return checkDays(c.RestartDays)
}

func (c Config) restarts() bool { return c.Act && c.Restart && !c.NeverRestart }

// looks gives the time of n looks.
func (c Config) looks(n int) time.Duration { return time.Duration(n*c.LookSec) * time.Second }

// window returns the window of the local day of t.
func (c Config) window(t time.Time) (start, end time.Time) {
	at := func(s string) time.Time {
		p, _ := time.Parse("15:04", s)
		t := t.Local()
		return time.Date(t.Year(), t.Month(), t.Day(), p.Hour(), p.Minute(), 0, 0, time.Local)
	}
	return at(c.WindowStart), at(c.WindowEnd)
}

// ended returns the last window that was over at t. Until today's is over, that is the one of the day before.
func (c Config) ended(t time.Time) (start, end time.Time) {
	if start, end = c.window(t); t.Before(end) {
		start, end = c.window(t.Local().AddDate(0, 0, -1))
	}
	return start, end
}

// Decide makes a plan. Anything unknown is a reason to hold.
func (c Config) Decide(s Scan, scanErr error, sit Situation, now time.Time) Plan {
	start, _ := c.window(now)
	if !now.Before(start) {
		start, _ = c.window(now.Local().AddDate(0, 0, 1))
	}
	p := Plan{At: now, ScanAt: s.At, Updates: s.Updates, Held: s.Held, Start: start}
	hold := func(format string, a ...any) { p.Reasons = append(p.Reasons, fmt.Sprintf(format, a...)) }
	age := now.Sub(s.At)
	switch {
	case scanErr != nil:
		hold("package scan unreadable: %v", scanErr)
	case !s.OK:
		hold("package scan incomplete")
	case s.OldLists:
		hold("package lists could not be refreshed")
	case !s.hasRebooted:
		hold("restart need unknown")
	case age > time.Duration(c.MaxScanAgeMin)*time.Minute || age < -5*time.Minute:
		hold("package scan from %s is not current", s.At.Local().Format("Jan 2 15:04"))
	}
	if s.Reboot {
		p.Restart, p.Why = true, "already needed"
	}
	for _, u := range s.Updates {
		if !p.Restart && (restartCore.MatchString(u.Name) || !s.Container && restartKernel.MatchString(u.Name)) {
			p.Restart, p.Why = true, u.Name
		}
	}
	if p.Restart && c.NeverRestart {
		p.Restart, p.Why = false, p.Why+", but this host is never restarted automatically"
	}
	if day := start; p.Restart {
		if in, _ := c.InWindow(now); in {
			day = now
		}
		if !c.restartDay(day) {
			p.Restart, p.Why = false, p.Why+", "+c.otherDay()
		}
	}
	if len(p.Reasons) == 0 && len(p.Updates) == 0 && !p.Restart {
		p.Decision = None
		return p
	}
	p.Reasons = append(p.Reasons, sit.Holds...)
	c.peers(&p, sit, now, hold)
	p.Decision = Update
	if len(p.Reasons) > 0 {
		p.Decision = Hold
	}
	return p
}

func (c Config) peers(p *Plan, sit Situation, now time.Time, hold func(string, ...any)) {
	if len(c.Group) == 0 {
		return
	}
	me := slices.Index(c.Group, sit.Host)
	if me < 0 {
		hold("host is not in its own group")
		return
	}
	if sit.PeerErr != nil {
		hold("peers unknown: %v", sit.PeerErr)
		return
	}
	for i, name := range c.Group {
		if i == me {
			continue
		}
		n := slices.IndexFunc(sit.Peers, func(h protocol.Heartbeat) bool { return h.Host == name })
		switch {
		case n < 0 || now.Sub(sit.Peers[n].Timestamp) > peerStale:
			hold("peer %s is not heard", name)
		case !sit.Peers[n].Healthy:
			hold("peer %s is unhealthy", name)
		case sit.Peers[n].Care != nil && slices.Contains([]string{Running, Checking, Restarting}, sit.Peers[n].Care.Update):
			hold("peer %s is updating", name)
		case sit.Peers[n].Care != nil && slices.Contains([]string{Failed, Unhealthy}, sit.Peers[n].Care.Update):
			hold("the update of peer %s went wrong", name)
		case alsoBad(p.Updates, sit.Peers[n].Machine) != "":
			hold("peer %s went wrong with %s", name, alsoBad(p.Updates, sit.Peers[n].Machine))
		case i < me && c.first(sit.Peers[n].Care, now):
			p.After = append(p.After, name)
		}
	}
}

// first reports whether a peer that is earlier in the group has its turn before the next window of this host ends. What it
// means to install after that must not cost this host the night.
func (c Config) first(peer *protocol.Care, now time.Time) bool {
	if peer == nil || peer.Decision != Update {
		return false
	}
	if peer.WindowStart.IsZero() || peer.WindowEnd.IsZero() {
		return true // an older release does not say when
	}
	_, end := c.window(now)
	if !now.Before(end) {
		_, end = c.window(now.Local().AddDate(0, 0, 1))
	}
	return now.Before(peer.WindowEnd) && peer.WindowStart.Before(end)
}

// Compare says what the night did differently from the plan.
func (c Config) Compare(p *Plan, s Scan) Review {
	start, end := c.ended(s.At)
	r := Review{Night: start.Format("2006-01-02"), At: s.At}
	differ := func(format string, a ...any) { r.Differences = append(r.Differences, fmt.Sprintf(format, a...)) }
	if p == nil || !p.Start.Equal(start) || start.Sub(p.At) > 2*time.Hour {
		differ("no plan from before the window")
		return r
	}
	changed := s.LastChange.After(start) && s.LastChange.Before(end)
	restarted := s.Boot.After(start) && s.Boot.Before(end)
	pending := map[string]Package{}
	for _, u := range s.Updates {
		pending[u.Name] = u
	}
	var left []string
	r.Planned = len(p.Updates)
	for _, u := range p.Updates {
		if still, ok := pending[u.Name]; ok && still.From == u.From {
			left = append(left, u.Name)
		}
	}
	r.Installed = r.Planned - len(left)
	switch {
	case p.Decision == Hold && (changed || restarted):
		differ("host was changed, but would have held: %s", strings.Join(p.Reasons, "; "))
	case p.Decision == Hold:
	case r.Planned > 0 && r.Installed == 0:
		differ("nothing installed, planned %d: %s", r.Planned, names(left))
	case len(left) > 0:
		differ("not installed: %s", names(left))
	case r.Planned == 0 && changed:
		differ("packages changed, none planned")
	}
	if p.Decision != Hold && p.Restart != restarted {
		// A host that acts restarts if the scan after the update says so, and the plan only guesses that. If it does not
		// restart itself, the maintenance does it later.
		if restarted && !c.restarts() {
			differ("restarted, not planned")
		} else if !restarted && !c.Act {
			differ("not restarted, planned because of %s", p.Why)
		}
	}
	r.Agrees = len(r.Differences) == 0
	return r
}

func names(l []string) string {
	if len(l) > maxList {
		return strings.Join(l[:maxList], ", ") + fmt.Sprintf(" and %d more", len(l)-maxList)
	}
	return strings.Join(l, ", ")
}

// Keeper makes a plan once a minute and a review once a day.
type Keeper struct {
	mu     sync.Mutex // the Warden writes metrics from several goroutines
	cfg    Config
	st     state
	next   time.Time
	again  time.Time // the next look whether to update
	waits  string    // the reason that was reported last
	last   *Attempt  // the one before the running update
	report func(protocol.AuditEvent)
}

// New returns nil when self-care is not configured. All methods accept a nil Keeper.
func New(cfg Config, report func(protocol.AuditEvent)) *Keeper {
	if cfg.ScanFile == "" {
		return nil
	}
	if err := cfg.defaults(); err != nil {
		log.Printf("rhizod selfcare: disabled: %v", err)
		return nil
	}
	k := &Keeper{cfg: cfg, report: report}
	if cfg.StateFile != "" {
		if data, err := os.ReadFile(cfg.StateFile); err == nil {
			if err := json.Unmarshal(data, &k.st); err != nil {
				log.Printf("rhizod selfcare: state file ignored: %v", err)
				k.st = state{}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rhizod selfcare: %v", err)
		}
	}
	if u := k.st.Update; u != nil && u.Result == Running {
		// Nobody has waited for the end. The check starts now.
		u.Ended, u.Result, u.Detail, u.Unknown = time.Now(), Checking, "the node was restarted meanwhile", true
		if u.Request != "" && !u.HasSnapshot {
			// The state of before the snapshot. Either the host has gone back to it, or the node ended before it had one. In
			// both cases nothing of the update is here.
			u.Result, u.Detail = Failed, "the host is as it was before the update: it went back to its snapshot, or the node ended before there was one"
			k.owe(Owed{Request: u.Request, Healthy: true, Detail: "nothing was installed", Until: time.Now().Add(owedFor)})
		}
		k.keep()
	}
	return k
}

// Due reports whether Tick would do something now, so that the caller can skip collecting the situation.
func (k *Keeper) Due(now time.Time) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return !now.Before(k.next)
}

// NeedsFailed reports whether the situation must list the failed units.
func (k *Keeper) NeedsFailed() bool { return k != nil && k.cfg.restarts() }

// NeedsPeers reports whether the plan depends on the heartbeats of a group.
func (k *Keeper) NeedsPeers() bool { return k != nil && len(k.cfg.Group) > 0 }

// Tick updates the plan. Inside the window the plan of before stays, because it is what the review compares.
func (k *Keeper) Tick(sit Situation, now time.Time) {
	if !k.Due(now) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.next = now.Add(k.cfg.looks(1))
	k.settle(sit.Host)
	k.check(sit, now)
	k.mend(sit, now)
	sit = k.unsettled(sit)
	start, end := k.cfg.window(now)
	if !now.Before(start) && now.Before(end) {
		return
	}
	s, err := ReadScan(k.cfg.ScanFile)
	k.sees(s, err)
	start, end = k.cfg.ended(now)
	night := start.Format("2006-01-02")
	reviewed := k.st.Review != nil && k.st.Review.Night == night
	if !reviewed && k.st.Plan != nil && k.st.Plan.Start.Equal(start) { // an older plan says nothing about this window
		if err == nil && s.OK && !s.At.Before(end) {
			r := k.cfg.Compare(k.st.Plan, s)
			k.st.Review = &r
			k.tell(sit.Host, "selfcare_review", map[bool]string{true: "agrees", false: "differs"}[r.Agrees],
				fmt.Sprintf("night=%s planned=%d installed=%d %s", r.Night, r.Planned, r.Installed, strings.Join(r.Differences, "; ")))
			// A clean subsequent night with nothing left to install supersedes an older failed update record.
			if r.Agrees && r.Planned == 0 && r.Installed == 0 && k.st.Update != nil && k.st.Update.Result == "failed" && k.st.Update.Night < r.Night {
				oldNight := k.st.Update.Night
				k.st.Update = nil
				k.tell(sit.Host, "selfcare_update", "cleared", fmt.Sprintf("cleared stale failed update from night=%s after clean review night=%s", oldNight, r.Night))
			}
		} else if now.Before(end.Add(time.Duration(k.cfg.MaxScanAgeMin) * time.Minute)) {
			return // keep the plan for a good scan from after the window, but not if there is none for hours
		}
	}
	p := k.cfg.Decide(s, err, sit, now)
	if old := k.st.Plan; old == nil || summary(*old) != summary(p) {
		k.tell(sit.Host, "selfcare_plan", p.Decision, summary(p))
	}
	k.st.Plan = &p
	k.keep()
}

func (k *Keeper) keep() {
	if err := k.save(); err != nil {
		log.Printf("rhizod selfcare: save state: %v", err)
	}
}

func (k *Keeper) tell(host, event, result, detail string) {
	if k.report == nil {
		log.Printf("rhizod selfcare: %s %s: %s", event, result, detail)
	} else {
		k.report(protocol.AuditEvent{Host: host, Event: event, Action: "report", Result: result, Detail: detail})
	}
}

func (k *Keeper) save() error {
	if k.cfg.StateFile == "" {
		return nil
	}
	data, err := json.MarshalIndent(k.st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.cfg.StateFile), 0o750); err != nil {
		return err
	}
	tmp := k.cfg.StateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil { // the host may restart right after this
		return err
	}
	return os.Rename(tmp, k.cfg.StateFile)
}

// Care is the short form for the heartbeat.
func (k *Keeper) Care() *protocol.Care {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.st.Plan == nil {
		return nil
	}
	p := k.st.Plan
	c := &protocol.Care{Decision: p.Decision, Updates: len(p.Updates), Security: security(p.Updates), Restart: p.Restart,
		After: p.After, Reason: strings.Join(p.Reasons, "; "), ScanAt: p.ScanAt}
	if k.st.Review != nil {
		c.Night, c.Agrees = k.st.Review.Night, k.st.Review.Agrees
	}
	// Until the next plan, which is made after the window.
	if u := k.st.Update; u != nil && (u.open() || !p.At.After(u.Started)) {
		if u.Settled {
			c.Update = OK // for the others too
		} else if u.Left > 0 && u.Result == Failed {
			c.Update, c.Left = OK, u.Left // for the others. The metrics and people hear that it has failed
		} else {
			c.Update = u.Result
		}
		if c.Update == OK {
			c.Decision = None // the next in the group may go
		}
	}
	if w := k.st.Wrong; w != nil && c.Update == "" {
		c.Update = w.Result
	}
	// A plan that was made inside a window, by a host without an earlier one, is for this window too.
	c.WindowStart, c.WindowEnd = k.cfg.window(p.At)
	if p.At.Before(c.WindowStart) || !p.At.Before(c.WindowEnd) {
		c.WindowStart, c.WindowEnd = k.cfg.window(p.Start)
	}
	c.WindowStart, c.WindowEnd = c.WindowStart.UTC(), c.WindowEnd.UTC()
	return c
}

func security(l []Package) (n int) {
	for _, u := range l {
		if u.Security {
			n++
		}
	}
	return n
}

// Metrics for the textfile collector. role is the one that plans: a node and a Warden on one host would both report.
func (k *Keeper) Metrics(role string) string {
	if k == nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.st.Plan == nil {
		return ""
	}
	var b strings.Builder
	gauge := func(name, help string, v any) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s{role=%q} %v\n", name, help, name, name, role, v)
	}
	num := func(v bool) int { return map[bool]int{true: 1}[v] }
	p := k.st.Plan
	fmt.Fprintf(&b, "# HELP rhizod_selfcare_decision What this host would do in its next window.\n# TYPE rhizod_selfcare_decision gauge\n")
	for _, d := range []string{None, Update, Hold} {
		fmt.Fprintf(&b, "rhizod_selfcare_decision{role=%q,decision=%q} %d\n", role, d, num(d == p.Decision))
	}
	gauge("rhizod_selfcare_updates_planned", "Packages this host would install.", len(p.Updates))
	gauge("rhizod_selfcare_security_planned", "Security updates among them.", security(p.Updates))
	gauge("rhizod_selfcare_restart_planned", "1 if the host would restart.", num(p.Restart))
	gauge("rhizod_selfcare_plan_timestamp_seconds", "When the plan was made.", p.At.Unix())
	if r := k.st.Review; r != nil {
		gauge("rhizod_selfcare_review_agrees", "1 if the last night did what this host had planned.", num(r.Agrees))
		gauge("rhizod_selfcare_review_differences", "Differences between plan and night.", len(r.Differences))
		gauge("rhizod_selfcare_review_timestamp_seconds", "Scan the review is based on.", r.At.Unix())
	}
	if u := k.st.Update; u != nil {
		fmt.Fprintf(&b, "# HELP rhizod_selfcare_update_result The last update that this host carried out by itself.\n# TYPE rhizod_selfcare_update_result gauge\n")
		for _, r := range []string{Running, Checking, Restarting, OK, Failed, Unhealthy} {
			fmt.Fprintf(&b, "rhizod_selfcare_update_result{role=%q,result=%q} %d\n", role, r, num(r == u.Result))
		}
		gauge("rhizod_selfcare_update_timestamp_seconds", "When it started.", u.Started.Unix())
	}
	return b.String()
}

func summary(p Plan) string {
	var l []string
	if n := len(p.Updates); n > 0 {
		var pk []string
		for _, u := range p.Updates {
			pk = append(pk, u.Name)
		}
		l = append(l, fmt.Sprintf("%d updates (%d security): %s", n, security(p.Updates), names(pk)))
	}
	if p.Why != "" {
		l = append(l, fmt.Sprintf("restart %s (%s)", map[bool]string{true: "yes", false: "no"}[p.Restart], p.Why))
	}
	if len(p.After) > 0 {
		l = append(l, "after "+strings.Join(p.After, ", "))
	}
	if len(p.Reasons) > 0 {
		l = append(l, "hold: "+strings.Join(p.Reasons, "; "))
	}
	if len(l) == 0 {
		return "nothing to do"
	}
	return strings.Join(l, " | ")
}

// Text describes the saved plan and review for people.
func (k *Keeper) Text() string {
	if k == nil {
		return "self-care is not configured\n"
	}
	var b strings.Builder
	if p := k.st.Plan; p == nil {
		b.WriteString("no plan yet\n")
	} else {
		fmt.Fprintf(&b, "Plan (%s) for %s, scan of %s\n  %s: %s\n", map[bool]string{true: "installs by itself", false: "report only"}[k.cfg.Act], p.Start.Local().Format("Mon Jan 2 15:04"),
			p.ScanAt.Local().Format("Jan 2 15:04"), p.Decision, summary(*p))
	}
	if u := k.st.Update; u != nil {
		fmt.Fprintf(&b, "Own update of %s: %s, %s\n", u.Started.Local().Format("Mon Jan 2 15:04"), u.Result, u.Detail)
	}
	if x := k.st.Bad; x != nil {
		b.WriteString(x.text())
	}
	if w := k.st.Wrong; w != nil {
		b.WriteString(w.text())
	}
	if r := k.st.Review; r != nil {
		fmt.Fprintf(&b, "Night of %s: planned %d, installed %d, %s\n", r.Night, r.Planned, r.Installed,
			map[bool]string{true: "as planned", false: "different:"}[r.Agrees])
		for _, d := range r.Differences {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
	}
	return b.String()
}

// Replay plans with the first scan and reviews with the second, without a mesh. For checks against past nights.
func Replay(cfg Config, before, after Scan) (string, error) {
	cfg.Group = nil
	if err := cfg.defaults(); err != nil {
		return "", err
	}
	p := cfg.Decide(before, nil, Situation{}, before.At)
	r := cfg.Compare(&p, after)
	return (&Keeper{cfg: cfg, st: state{Plan: &p, Review: &r}}).Text(), nil
}
