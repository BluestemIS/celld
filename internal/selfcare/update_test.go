package selfcare

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

type nightly struct {
	t    *testing.T
	cfg  Config
	k    *Keeper
	said []string
	sit  Situation
}

func newNightly(t *testing.T) *nightly {
	d := t.TempDir()
	n := &nightly{t: t, cfg: Config{ScanFile: filepath.Join(d, "scan"), StateFile: filepath.Join(d, "care.json"), Act: true}, sit: Situation{Host: "node1"}}
	n.scan(evening, "a=1>2", "b=1>2")
	n.start()
	n.k.Tick(n.sit, evening)
	return n
}

func (n *nightly) start() {
	n.k = New(n.cfg, func(e protocol.AuditEvent) {
		if e.Event == "selfcare_update" {
			n.said = append(n.said, e.Result+": "+e.Detail)
		}
	})
}

func (n *nightly) scan(at time.Time, updates ...string) {
	n.t.Helper()
	n.write(host{at: at, boot: evening, change: evening, updates: updates})
}

func (n *nightly) write(h host) {
	n.t.Helper()
	if err := os.WriteFile(n.cfg.ScanFile, []byte(h.text()), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

func unix(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

func (n *nightly) result(want, detail string) {
	n.t.Helper()
	u := n.k.st.Update
	if u == nil || u.Result != want || !strings.Contains(u.Detail, detail) {
		n.t.Fatalf("got %+v, want %s with %q\n%s", u, want, detail, strings.Join(n.said, "\n"))
	}
}

// looks lets minutes pass from the time given.
func (n *nightly) looks(from time.Time, minutes int) {
	for i := range minutes {
		n.k.Tick(n.sit, from.Add(time.Duration(i+1)*time.Minute))
	}
}

func TestUpdateOfANight(t *testing.T) {
	n := newNightly(t)
	at := night.Add(5 * time.Minute)
	n.scan(at, "a=1>2", "b=1>2")
	if n.k.Begin(n.sit, evening) || n.k.Begin(n.sit, night.Truncate(24*time.Hour).Add(40*time.Hour)) {
		t.Error("outside of the window")
	}
	if !n.k.Begin(n.sit, at) || n.k.Begin(n.sit, at.Add(2*time.Minute)) {
		t.Fatal("must begin exactly once")
	}
	if c := n.k.Care(); c.Update != Running || c.Decision != Update {
		t.Errorf("%+v", c)
	}
	end := at.Add(5 * time.Minute)
	n.k.End("node1", Installed, nil, end)
	n.scan(end.Add(-time.Second))
	n.looks(end, 5)
	n.result(Checking, "") // the scan is from before the end
	n.scan(end.Add(time.Minute))
	n.k.Tick(n.sit, end.Add(6*time.Minute))
	n.result(OK, "2 of 2 installed")
	if c := n.k.Care(); c.Update != OK || c.Decision != None {
		t.Errorf("the next host must see that this one is done: %+v", c)
	}
	n.start()
	if n.k.Begin(n.sit, end.Add(20*time.Minute)) {
		t.Error("twice in a night, after a restart of the node")
	}
	if !strings.Contains(n.k.Metrics("serve"), `rhizod_selfcare_update_result{role="serve",result="ok"} 1`) || !strings.Contains(n.k.Text(), "Own update of") {
		t.Error(n.k.Metrics("serve"), n.k.Text())
	}
	next := at.AddDate(0, 0, 1)
	n.scan(next, "c=1>2")
	if !n.k.Begin(n.sit, next) {
		t.Error("the next night is a new one")
	}
}

func TestUpdateWaits(t *testing.T) {
	at := night.Add(5 * time.Minute)
	for name, change := range map[string]func(*nightly){
		"not allowed":    func(n *nightly) { n.cfg.Act = false; n.start() },
		"old scan":       func(n *nightly) { n.scan(at.Add(-5*time.Hour), "a=1>2") },
		"nothing to do":  func(n *nightly) { n.scan(at) },
		"paused":         func(n *nightly) { n.sit.Holds = []string{"paused: x"} },
		"unwritable":     func(n *nightly) { n.cfg.StateFile = "/proc/none/care.json"; n.start() },
		"peer not heard": func(n *nightly) { n.cfg.Group = []string{"node1", "node2"}; n.start() },
		"window ends":    nil,
	} {
		n, when := newNightly(t), at
		n.scan(at, "a=1>2")
		if change == nil {
			_, end := n.k.cfg.window(at)
			when = end.Add(-10 * time.Minute)
			n.scan(when, "a=1>2")
		} else {
			change(n)
		}
		if n.k.Begin(n.sit, when) || n.k.st.Update != nil {
			t.Errorf("%s: it began", name)
		}
	}
}

func TestUpdateGoesWrong(t *testing.T) {
	at := night.Add(5 * time.Minute)
	begin := func(t *testing.T) *nightly {
		n := newNightly(t)
		n.scan(at, "a=1>2", "b=1>2")
		if !n.k.Begin(n.sit, at) {
			t.Fatal("did not begin")
		}
		return n
	}
	t.Run("refused", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", Refused, errors.New("busy"), at.Add(time.Second))
		if n.k.Begin(n.sit, at.Add(5*time.Minute)) || !n.k.Begin(n.sit, at.Add(11*time.Minute)) {
			t.Error("it must try again, but not at once")
		}
	})
	t.Run("half installed", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", Broken, errors.New("exit 1"), at.Add(time.Minute))
		n.scan(at.Add(2*time.Minute), "b=1>2")
		n.looks(at.Add(time.Minute), 4)
		n.result(Failed, "exit 1; 1 of 2 installed; not installed: b")
	})
	t.Run("service does not come back", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", Installed, nil, at.Add(time.Minute))
		n.scan(at.Add(2 * time.Minute))
		n.sit.Sick, n.sit.Holds = true, []string{"own service unhealthy"}
		n.looks(at.Add(time.Minute), 29)
		n.result(Checking, "")
		n.looks(at.Add(30*time.Minute), 3)
		n.result(Unhealthy, "own service unhealthy; 2 of 2 installed")
	})
	t.Run("service comes back", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", Installed, nil, at.Add(time.Minute))
		n.scan(at.Add(2 * time.Minute))
		n.sit.Sick, n.sit.Holds = true, []string{"own service unhealthy"}
		n.looks(at.Add(time.Minute), 5)
		n.sit.Sick, n.sit.Holds = false, nil
		n.looks(at.Add(6*time.Minute), 2)
		n.result(Checking, "")
		n.looks(at.Add(8*time.Minute), 1)
		n.result(OK, "")
	})
	t.Run("no scan", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", Installed, nil, at.Add(time.Minute))
		n.looks(at.Add(time.Minute), 32)
		n.result(Failed, "no new package scan")
	})
	t.Run("no answer", func(t *testing.T) {
		n := begin(t)
		n.k.End("node1", NoAnswer, errors.New("gone"), at.Add(time.Minute))
		n.scan(at.Add(2*time.Minute), "b=1>2")
		n.looks(at.Add(time.Minute), 5)
		n.result(Checking, "") // it may still be at work
		n.scan(at.Add(7 * time.Minute))
		n.looks(at.Add(7*time.Minute), 1)
		n.result(OK, "gone; 2 of 2 installed")
	})
	t.Run("node restarted", func(t *testing.T) {
		n := begin(t)
		n.start()
		n.result(Checking, "restarted meanwhile")
		if n.k.Begin(n.sit, at.Add(20*time.Minute)) {
			t.Error("again in the same night")
		}
	})
}

func TestTurnsDuringUpdates(t *testing.T) {
	c := conf(t)
	c.Group = []string{"node1", "node3"}
	for state, want := range map[string]string{Running: "is updating", Checking: "is updating", Failed: "went wrong", Unhealthy: "went wrong", OK: "", "": ""} {
		peer := protocol.Heartbeat{Host: "node1", Healthy: true, Timestamp: evening, Care: &protocol.Care{Decision: None, Update: state}}
		p := c.Decide(host{at: evening, boot: evening, updates: []string{"a=1>2"}}.scan(t), nil, Situation{Host: "node3", Peers: []protocol.Heartbeat{peer}}, evening)
		if got := strings.Join(p.Reasons, ";"); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: %q", state, got)
		}
	}
}

// A refused attempt has done nothing, so what went wrong the night before still stands, also for the alert.
func TestRefusalKeepsTheLastResult(t *testing.T) {
	n := newNightly(t)
	at := night.Add(5 * time.Minute)
	n.scan(at, "a=1>2", "b=1>2")
	if !n.k.Begin(n.sit, at) {
		t.Fatal("first night")
	}
	n.k.End("node1", Broken, errors.New("no space"), at.Add(time.Minute))
	n.scan(at.Add(10*time.Minute), "a=1>2", "b=1>2")
	n.looks(at.Add(10*time.Minute), 6)
	n.result(Failed, "no space")
	next := at.AddDate(0, 0, 1)
	n.scan(next, "a=1>2", "b=1>2")
	for i := range 2 { // it may be tried again that night, and refused again
		if !n.k.Begin(n.sit, next.Add(time.Duration(i)*30*time.Minute)) {
			t.Fatalf("try %d of the second night", i+1)
		}
		n.k.End("node1", Refused, errors.New("lease busy"), next.Add(time.Duration(i)*30*time.Minute))
		n.result(Failed, "no space")
	}
	if !strings.Contains(n.k.Metrics("serve"), `result="failed"} 1`) {
		t.Error(n.k.Metrics("serve"))
	}
	n.start() // also after a restart of the node
	n.result(Failed, "no space")
}

// Here rhizod does not restart its host; somebody else does it after the window. That is no difference from the plan.
func TestReviewOfOwnUpdateWithRestartLater(t *testing.T) {
	old := evening.AddDate(0, 0, -5)
	before := host{at: evening, boot: old, change: old, updates: []string{"glibc=1>2"}}
	after := host{at: morning, boot: old, change: night}
	for _, act := range []bool{false, true} {
		cfg := conf(t)
		cfg.Act = act
		p := cfg.Decide(before.scan(t), nil, Situation{}, evening.Add(time.Minute))
		if !p.Restart {
			t.Fatal("glibc needs a restart")
		}
		if r := cfg.Compare(&p, after.scan(t)); r.Agrees != act {
			t.Errorf("act=%v: %+v", act, r)
		}
	}
}
