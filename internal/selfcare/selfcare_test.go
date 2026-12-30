package selfcare

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

var (
	evening = time.Date(2026, 12, 22, 23, 30, 0, 0, time.Local)
	morning = time.Date(2026, 12, 23, 6, 30, 0, 0, time.Local)
	night   = time.Date(2026, 12, 23, 1, 10, 0, 0, time.Local)
)

type host struct {
	at, boot, change time.Time
	role             string
	reboot           int
	updates          []string // name=from>to
	extra            string
}

func (h host) text() string {
	if h.role == "" {
		h.role = "vm"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP x y\npatch_scan_info{os=\"rocky\",role=%q} 1\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\n"+
		"patch_scan_timestamp_seconds %d\npatch_boot_time_seconds %d\npatch_last_package_change_timestamp_seconds %d\npatch_reboot_required %d\n", h.role, h.at.Unix(), h.boot.Unix(), h.change.Unix(), h.reboot)
	held := 0
	for _, u := range h.updates {
		name, v, _ := strings.Cut(u, "=")
		from, to, _ := strings.Cut(v, ">")
		isHeld := strings.HasPrefix(name, "held-")
		if isHeld {
			held++
		}
		fmt.Fprintf(&b, "patch_package_update_available{package=%q,current=%q,available=%q,security=\"%v\",repo=\"a}b\",held=\"%v\"} 1\n", name, from, to, strings.HasPrefix(name, "sec-"), isHeld)
	}
	fmt.Fprintf(&b, "patch_updates_pending %d\npatch_updates_held %d\n%s", len(h.updates), held, h.extra)
	return b.String()
}

func (h host) scan(t *testing.T) Scan {
	t.Helper()
	s, err := ParseScan([]byte(h.text()))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func conf(t *testing.T) Config {
	c := Config{}
	if err := c.defaults(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDecide(t *testing.T) {
	old := evening.AddDate(0, 0, -5)
	base := host{at: evening, boot: old, change: old}
	with := func(f func(*host)) host { h := base; f(&h); return h }
	for name, c := range map[string]struct {
		h       host
		sit     Situation
		never   bool
		want    string
		restart bool
		reason  string
	}{
		"nothing":               {h: base, want: None},
		"only held":             {h: with(func(h *host) { h.updates = []string{"held-kernel=1>2"} }), want: None},
		"update":                {h: with(func(h *host) { h.updates = []string{"curl=1>2", "sec-x=1>2"} }), want: Update},
		"systemd restarts":      {h: with(func(h *host) { h.updates = []string{"systemd=1>2"} }), want: Update, restart: true},
		"systemd-libs does not": {h: with(func(h *host) { h.updates = []string{"systemd-libs=1>2"} }), want: Update},
		"kernel in a VM":        {h: with(func(h *host) { h.updates = []string{"kernel=1>2"} }), want: Update, restart: true},
		"kernel in a container": {h: with(func(h *host) { h.updates = []string{"kernel=1>2"}; h.role = "container" }), want: Update},
		"restart left over":     {h: with(func(h *host) { h.reboot = 1 }), want: Update, restart: true},
		"never restarted":       {h: with(func(h *host) { h.updates = []string{"glibc=1>2"} }), never: true, want: Update},
		"never, nothing else":   {h: with(func(h *host) { h.reboot = 1 }), never: true, want: None},
		"old scan":              {h: with(func(h *host) { h.at = evening.Add(-4 * time.Hour) }), want: Hold, reason: "not current"},
		"scan of the future":    {h: with(func(h *host) { h.at = evening.Add(time.Hour) }), want: Hold, reason: "not current"},
		"failed scan":           {h: with(func(h *host) { h.extra = "patch_scan_success 0\npatch_collector_success{collector=\"updates\"} 0\n" }), want: Hold, reason: "incomplete"},
		"cut off list":          {h: with(func(h *host) { h.extra = "patch_updates_pending 7\n" }), want: Hold, reason: "incomplete"},
		"offline":               {h: with(func(h *host) { h.extra = "patch_scan_success 0\npatch_collector_success{collector=\"metadata\"} 0\n" }), want: Hold, reason: "could not be refreshed"},
		"paused":                {h: with(func(h *host) { h.updates = []string{"curl=1>2"} }), sit: Situation{Holds: []string{"paused: x"}}, want: Hold, reason: "paused"},
		"paused, nothing to do": {h: base, sit: Situation{Holds: []string{"paused: x"}}, want: None},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := conf(t)
			cfg.NeverRestart = c.never
			p := cfg.Decide(c.h.scan(t), nil, c.sit, evening)
			if p.Decision != c.want || p.Restart != c.restart || !strings.Contains(strings.Join(p.Reasons, ";"), c.reason) {
				t.Errorf("%+v", p)
			}
			if !p.Start.Equal(time.Date(2026, 12, 23, 1, 0, 0, 0, time.Local)) {
				t.Error("window", p.Start)
			}
		})
	}
	if p := conf(t).Decide(Scan{}, os.ErrNotExist, Situation{}, evening); p.Decision != Hold {
		t.Error("no scan must hold", p)
	}
	for _, bad := range []string{"", "patch_updates_pending 0\n", "patch_scan_timestamp_seconds x\n"} {
		if _, err := ParseScan([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTurns(t *testing.T) {
	cfg := conf(t)
	cfg.Group = []string{"node1", "node3", "node2"}
	s := host{at: evening, updates: []string{"curl=1>2"}}.scan(t)
	hb := func(h string, healthy bool, age time.Duration, decision string) protocol.Heartbeat {
		return protocol.Heartbeat{Host: h, Healthy: healthy, Timestamp: evening.Add(-age), Care: &protocol.Care{Decision: decision}}
	}
	fine := []protocol.Heartbeat{hb("node1", true, 0, Update), hb("node3", true, 0, Update), hb("node2", true, 0, None)}
	for name, c := range map[string]struct {
		host   string
		peers  []protocol.Heartbeat
		err    error
		want   string
		after  string
		reason string
	}{
		"first":        {"node1", fine, nil, Update, "", ""},
		"second":       {"node3", fine, nil, Update, "node1", ""},
		"third":        {"node2", fine, nil, Update, "node1,node3", ""},
		"peer is ill":  {"node1", []protocol.Heartbeat{fine[0], hb("node3", false, 0, None), fine[2]}, nil, Hold, "", "node3 is unhealthy"},
		"peer silent":  {"node1", []protocol.Heartbeat{fine[0], fine[1], hb("node2", true, 3*time.Minute, None)}, nil, Hold, "", "node2 is not heard"},
		"peer absent":  {"node1", fine[:2], nil, Hold, "", "node2 is not heard"},
		"old version":  {"node3", []protocol.Heartbeat{{Host: "node1", Healthy: true, Timestamp: evening}, fine[1], fine[2]}, nil, Update, "", ""},
		"mesh down":    {"node1", nil, os.ErrDeadlineExceeded, Hold, "", "peers unknown"},
		"not a member": {"hv1", fine, nil, Hold, "", "not in its own group"},
	} {
		p := cfg.Decide(s, nil, Situation{Host: c.host, Peers: c.peers, PeerErr: c.err}, evening)
		if p.Decision != c.want || strings.Join(p.After, ",") != c.after || !strings.Contains(strings.Join(p.Reasons, ";"), c.reason) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestCompare(t *testing.T) {
	old := evening.AddDate(0, 0, -5)
	before := host{at: evening, boot: old, change: old, updates: []string{"curl=1>2", "systemd=1>2"}}
	good := host{at: morning, boot: night, change: night}
	idle := host{at: morning, boot: old, change: old}
	for name, c := range map[string]struct {
		before, after host
		holds         []string
		want          string // "" = agrees
	}{
		"as planned":         {before, good, nil, ""},
		"newer one is out":   {before, host{at: morning, boot: night, change: night, updates: []string{"curl=2>3"}}, nil, ""},
		"newer, not applied": {before, host{at: morning, boot: night, change: night, updates: []string{"curl=1>3"}}, nil, "not installed: curl"},
		"nothing happened":   {before, host{at: morning, boot: old, change: old, updates: before.updates}, nil, "nothing installed, planned 2"},
		"no restart":         {before, host{at: morning, boot: old, change: night}, nil, "not restarted, planned because of systemd"},
		"surprise restart":   {host{at: evening, boot: old, change: old}, host{at: morning, boot: night, change: old}, nil, "restarted, not planned"},
		"surprise packages":  {host{at: evening, boot: old, change: old}, host{at: morning, boot: old, change: night}, nil, "none planned"},
		"quiet night":        {host{at: evening, boot: old, change: old}, idle, nil, ""},
		"held, untouched":    {before, host{at: morning, boot: old, change: old, updates: before.updates}, []string{"paused"}, ""},
		"held, but patched":  {before, good, []string{"paused"}, "would have held: paused"},
		"day change":         {before, host{at: morning, boot: night, change: morning.Add(-time.Minute)}, nil, ""},
	} {
		cfg := conf(t)
		p := cfg.Decide(c.before.scan(t), nil, Situation{Holds: c.holds}, evening.Add(time.Minute))
		r := cfg.Compare(&p, c.after.scan(t))
		if r.Agrees != (c.want == "") || !strings.Contains(strings.Join(r.Differences, ";"), c.want) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	cfg := conf(t)
	stale := cfg.Decide(before.scan(t), nil, Situation{}, evening.Add(-3*time.Hour))
	for _, p := range []*Plan{nil, &stale} {
		if r := cfg.Compare(p, good.scan(t)); r.Agrees {
			t.Error("a review needs a plan from just before the window")
		}
	}
}

// A whole night with a restart of rhizod in the middle.
func TestNight(t *testing.T) {
	d := t.TempDir()
	cfg := Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "state", "care.json")}
	old := evening.AddDate(0, 0, -5)
	put := func(h host) {
		if err := os.WriteFile(cfg.ScanFile, []byte(h.text()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var said []string
	report := func(e protocol.AuditEvent) { said = append(said, e.Event+" "+e.Result) }
	before := host{at: evening, boot: old, change: old, updates: []string{"sec-a=1>2"}}
	put(before)
	k := New(cfg, report)
	k.Tick(Situation{Host: "node1"}, evening)
	k.Tick(Situation{Host: "node1"}, evening.Add(10*time.Second)) // not due
	k.Tick(Situation{Host: "node1"}, night.Add(-15*time.Minute))
	if c := k.Care(); c.Decision != Update || c.Updates != 1 || c.Security != 1 || !strings.Contains(k.Metrics("serve"), `rhizod_selfcare_decision{role="serve",decision="update"} 1`) {
		t.Fatalf("%+v", c)
	}
	k = New(cfg, report) // restarted during the window, packages already installed
	after := host{at: night, boot: old, change: night}
	put(after)
	k.Tick(Situation{Host: "node1"}, night.Add(time.Minute))
	if k.Care().Updates != 1 {
		t.Error("the plan of the evening must survive the window")
	}
	k.Tick(Situation{Host: "node1"}, morning) // the scan is still from inside the window
	if k.st.Review != nil {
		t.Error("reviewed too early")
	}
	after.at = morning
	put(after)
	k.Tick(Situation{Host: "node1"}, morning.Add(5*time.Minute))
	k.Tick(Situation{Host: "node1"}, morning.Add(10*time.Minute))
	if c := k.Care(); c.Night != "2026-12-23" || !c.Agrees || c.Decision != None {
		t.Errorf("%+v", c)
	}
	if got := strings.Join(said, ","); got != "selfcare_plan update,selfcare_review agrees,selfcare_plan none" {
		t.Error(got)
	}
	if out := New(cfg, nil).Text(); !strings.Contains(out, "as planned") {
		t.Error(out)
	}
	var off *Keeper = New(Config{}, nil)
	off.Tick(Situation{}, evening)
	if off.Care() != nil || off.Metrics("serve") != "" || off.NeedsPeers() || off.Due(evening) {
		t.Error("not configured must be silent")
	}
	if New(Config{ScanFile: "x", WindowStart: "23:00", WindowEnd: "02:00"}, nil) != nil {
		t.Error("bad window accepted")
	}
}

// Report only is a property of the package, not of a setting: it cannot start a program or open a connection.
func TestCannotAct(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		a, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range a.Imports {
			switch p := strings.Trim(i.Path.Value, `"`); {
			case p == "os/exec", p == "syscall", p == "net", strings.HasPrefix(p, "net/"), strings.Contains(p, "x/sys"),
				strings.Contains(p, "github.com/BluestemIS/rhizod/internal/") && !strings.HasSuffix(p, "/protocol"):
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
}

// A window that ends just before midnight has its first good scan on the next day.
func TestNightEndsAtMidnight(t *testing.T) {
	d := t.TempDir()
	cfg := Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), WindowStart: "22:25", WindowEnd: "23:54"}
	day := time.Date(2026, 12, 24, 0, 0, 0, 0, time.Local)
	at := func(h, m int) time.Time { return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute) }
	old := day.AddDate(0, 0, -5)
	var said []string
	k := New(cfg, func(e protocol.AuditEvent) { said = append(said, e.Event+" "+e.Result) })
	look := func(now time.Time, h host) {
		t.Helper()
		if err := os.WriteFile(cfg.ScanFile, []byte(h.text()), 0o600); err != nil {
			t.Fatal(err)
		}
		k.Tick(Situation{Host: "node1"}, now)
	}
	look(at(22, 20), host{at: at(22, 10), boot: old, change: old, updates: []string{"sec-a=1>2"}})
	done := host{at: at(23, 0), boot: old, change: at(22, 40)}
	look(at(23, 10), done)
	for _, now := range []time.Time{at(23, 59), at(24, 0), at(24, 30)} {
		look(now, done) // the scan is still from inside the window
	}
	if k.st.Review != nil || k.Care().Updates != 1 {
		t.Fatalf("the plan must wait for a scan from after the window: %+v", k.Care())
	}
	done.at = at(24, 51)
	look(at(24, 52), done)
	if r := k.st.Review; r == nil || r.Night != "2026-12-24" || !r.Agrees || r.Planned != 1 || r.Installed != 1 {
		t.Fatalf("%+v", r)
	}
	// The rest of the day and the next evening bring no second review.
	for _, now := range []time.Time{at(25, 52), at(32, 0), at(46, 20)} {
		done.at = now.Add(-5 * time.Minute)
		look(now, done)
	}
	if got := strings.Join(said, ","); got != "selfcare_plan update,selfcare_review agrees,selfcare_plan none" {
		t.Error(got)
	}
	// A quiet second night is reviewed too.
	done.at = at(48, 40)
	look(at(48, 41), done)
	if r := k.st.Review; r.Night != "2026-12-25" || !r.Agrees {
		t.Errorf("%+v", r)
	}
}

// A scan that stays broken after the window must not keep the plan of the evening for long.
func TestPlanIsNotFrozen(t *testing.T) {
	for name, w := range map[string][2]string{"before midnight": {"22:25", "23:54"}, "after midnight": {"00:10", "01:05"}, "default": {"01:00", "06:00"}} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			cfg := Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), WindowStart: w[0], WindowEnd: w[1]}
			if err := cfg.defaults(); err != nil {
				t.Fatal(err)
			}
			start, end := cfg.window(time.Date(2026, 12, 20, 12, 0, 0, 0, time.Local))
			put := func(at time.Time) {
				h := host{at: at, boot: start.AddDate(0, 0, -5), change: start.AddDate(0, 0, -5), updates: []string{"sec-a=1>2"}}
				if err := os.WriteFile(cfg.ScanFile, []byte(h.text()), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			k := New(cfg, nil)
			look := func(now time.Time) string { k.Tick(Situation{Host: "a"}, now); return k.Care().Decision }
			put(start.Add(-20 * time.Minute))
			if got := look(start.Add(-2 * time.Minute)); got != Update {
				t.Fatal(got)
			}
			if got := look(end.Add(2 * time.Hour)); got != Update || k.st.Review != nil {
				t.Errorf("a late scan is waited for: %s %+v", got, k.st.Review)
			}
			if got := look(end.Add(3*time.Hour + time.Minute)); got != Hold {
				t.Errorf("still %s three hours after the window without a scan", got)
			}
			// Days later the scan works again. There is nothing to compare it with, so nothing differs.
			put(start.AddDate(0, 0, 3).Add(-3 * time.Hour))
			if got := look(start.AddDate(0, 0, 3).Add(-3*time.Hour + time.Minute)); got != Update || k.st.Review != nil {
				t.Errorf("after days: %s %+v", got, k.st.Review)
			}
		})
	}
}

// A host that was off since the evening is compared as soon as it has a scan, however late.
func TestReviewAfterHostWasOff(t *testing.T) {
	d := t.TempDir()
	cfg := Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), WindowStart: "22:25", WindowEnd: "23:54"}
	start, _ := cfg.window(time.Date(2026, 12, 20, 12, 0, 0, 0, time.Local))
	old := start.AddDate(0, 0, -5)
	put := func(at time.Time) {
		if err := os.WriteFile(cfg.ScanFile, []byte(host{at: at, boot: old, change: old, updates: []string{"sec-a=1>2"}}.text()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(start.Add(-20 * time.Minute))
	New(cfg, nil).Tick(Situation{Host: "a"}, start.Add(-2*time.Minute))
	back := start.Add(12 * time.Hour)
	put(back)
	k := New(cfg, nil)
	k.Tick(Situation{Host: "a"}, back.Add(time.Minute))
	if r := k.st.Review; r == nil || r.Agrees || r.Night != "2026-12-20" {
		t.Errorf("%+v", r)
	}
}

func TestStaleFailedUpdateClearedByCleanReview(t *testing.T) {
	d := t.TempDir()
	cfg := Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), WindowStart: "22:30", WindowEnd: "23:59"}
	if err := cfg.defaults(); err != nil {
		t.Fatal(err)
	}
	start, end := cfg.window(time.Date(2026, 12, 28, 12, 0, 0, 0, time.Local))
	old := start.AddDate(0, 0, -5)
	put := func(at time.Time) {
		if err := os.WriteFile(cfg.ScanFile, []byte(host{at: at, boot: old, change: old}.text()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k := New(cfg, nil)
	// Seed an older failed update from the previous night.
	k.st.Update = &Attempt{Night: "2026-12-27", Result: "failed", Detail: "0 of 2 installed"}
	put(start.Add(-15 * time.Minute))
	k.Tick(Situation{Host: "node1"}, start.Add(-5*time.Minute))
	if k.st.Update == nil {
		t.Fatal("stale failed update should remain until a clean subsequent review")
	}
	put(end.Add(5 * time.Minute))
	k.Tick(Situation{Host: "node1"}, end.Add(6*time.Minute))
	if k.st.Update != nil {
		t.Fatalf("expected stale failed update to be cleared after clean review, got %+v", k.st.Update)
	}
}
