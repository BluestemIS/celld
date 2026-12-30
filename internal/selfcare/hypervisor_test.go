package selfcare

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// The nights of these tests are Wednesday, 2026-12-23.
func onHypervisor(days ...string) func(*Config) {
	return func(c *Config) { c.Hypervisor, c.RestartDays = true, days }
}

func TestRestartOnlyOnItsDay(t *testing.T) {
	// Another day: the packages come, the restart waits.
	r := newRestarting(t, onHypervisor("tuesday"))
	r.updated()
	r.result(OK, "1 of 1 installed; but this host restarts itself only on tuesday; "+needsRestart)
	if r.k.RestartNow(r.sit, r.at.Add(20*time.Minute)) {
		t.Error("restarts on a wednesday")
	}

	// Only a restart is due: nothing begins on another day, and the host is in nobody's way.
	r = newRestarting(t, onHypervisor("tuesday"))
	r.scan(evening.Add(time.Minute), true)
	r.looks(evening.Add(time.Minute), 1)
	if p := r.k.st.Plan; p.Decision != None || p.Restart || !strings.Contains(p.Why, "only on tuesday") {
		t.Errorf("%+v", p)
	}
	r.scan(r.at, true)
	if r.k.Begin(r.sit, r.at) {
		t.Error("began a restart on a wednesday")
	}

	// Its day, in any spelling.
	r = newRestarting(t, onHypervisor("Wednesday"))
	r.scan(evening.Add(time.Minute), true)
	r.looks(evening.Add(time.Minute), 1)
	if p := r.k.st.Plan; p.Decision != Update || !p.Restart {
		t.Errorf("%+v", p)
	}
	r.scan(r.at, true)
	if !r.k.Begin(r.sit, r.at) {
		t.Error("does not begin on its day")
	}
	r = newRestarting(t, onHypervisor("wednesday"))
	r.updated()
	r.result(Restarting, "1 of 1 installed")

	if New(Config{ScanFile: "x", RestartDays: []string{"tue"}}, nil) != nil {
		t.Error("a day that does not exist would mean never")
	}
	for days, want := range map[string]bool{"": true, "tuesday": false, "monday,wednesday": true} {
		c := Config{}
		if days != "" {
			c.RestartDays = strings.Split(days, ",")
		}
		if ok, err := c.RestartDay(night); ok != want || err != nil {
			t.Errorf("%q: %v %v", days, ok, err)
		}
	}
}

func TestReasonsToStay(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	now := r.updated()
	r.sit.Stay = []string{"guest guest1 is unhealthy"}
	for i := range slowTurn - 5 {
		if r.k.RestartNow(r.sit, now.Add(time.Duration(i)*time.Minute)) {
			t.Fatal("restarts although a guest is unhealthy")
		}
		r.k.Tick(r.sit, now.Add(time.Duration(i)*time.Minute))
	}
	r.result(Restarting, "") // it is still waiting for its turn
	if r.k.Phase() != Due {
		t.Error(r.k.Phase())
	}
	r.looks(now.Add(25*time.Minute), 8)
	r.result(OK, "not restarted: guest guest1 is unhealthy; "+needsRestart)
	if r.k.Unsettled() != nil {
		t.Error("nothing went wrong")
	}
}

func TestHypervisorSaysSoForTwoMinutes(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	r.updated()
	wanted := r.k.st.Update.Wanted
	if r.k.RestartNow(r.sit, wanted.Add(119*time.Second)) {
		t.Error("a watchdog can have missed it")
	}
	if !r.k.RestartNow(r.sit, wanted.Add(121*time.Second)) {
		t.Error("does not restart")
	}
}

// back lets the hypervisor restart for a kernel and come back.
func (r *restarting) back(kernel string) time.Time {
	r.t.Helper()
	now := r.updated()
	r.sit.Next = kernel
	now = r.restart(now)
	if r.k.Phase() != Back {
		r.t.Fatalf("phase %d", r.k.Phase())
	}
	r.scan(now.Add(time.Minute), false)
	return now
}

func TestHypervisorIsBack(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	now := r.back("6.1.20")
	r.sit.Sick, r.sit.Holds = true, []string{"guest guest1 ran before and does not run"}
	r.looks(now, 5)
	r.result(Checking, "") // guests need time
	r.sit.Sick, r.sit.Holds = false, nil
	r.looks(now.Add(5*time.Minute), steady)
	r.result(OK, "the host has restarted")
	if r.k.Unsettled() != nil || r.k.Phase() != NoRestart {
		t.Error("still open")
	}
}

// A restart that went wrong is the last thing that the hypervisor does by itself, also on later days, until somebody
// has settled it.
func TestBadRestartStopsEverything(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	now := r.back("6.1.20")
	r.sit.Sick, r.sit.Holds = true, []string{"guest guest1 ran before and does not run"}
	r.looks(now, checkTime+2)
	r.result(Unhealthy, "guest guest1 ran before and does not run")
	b := r.k.Unsettled()
	if b == nil || !b.Restart || b.Kernel != "6.1.20" || len(b.Packages) != 1 || b.Packages[0] != "a 2" || !strings.Contains(b.Detail, "guest guest1") {
		t.Fatalf("%+v", b)
	}
	if r.k.RestartNow(r.sit, now.Add(40*time.Minute)) {
		t.Error("a second restart")
	}
	if !strings.Contains(r.k.Text(), "is not settled") {
		t.Error(r.k.Text())
	}

	// A week later all is well again, and new updates want a restart.
	r.sit = Situation{Host: "node1"}
	r.start()
	week := r.at.AddDate(0, 0, 7)
	r.scan(week, true, "b=1>2")
	r.k.Tick(r.sit, week.Add(-3*time.Hour))
	if r.k.Begin(r.sit, week) || r.k.RestartNow(r.sit, week) {
		t.Fatal("goes on although nobody has settled the bad restart")
	}
	if c := r.k.Care(); c.Decision != Hold || !strings.Contains(c.Reason, "nobody has settled it") {
		t.Errorf("%+v", c)
	}
	if r.cfg.Settle(" ") == nil {
		t.Error("settled without a word")
	}
	if err := r.cfg.Settle("started guest1 by hand"); err != nil {
		t.Fatal(err)
	}
	r.k.Tick(r.sit, week.Add(time.Minute))
	if r.k.Unsettled() != nil {
		t.Fatal("not settled")
	}
	if _, err := os.Stat(r.cfg.settledFile()); err == nil {
		t.Error("the word would settle the next one too")
	}
	if !r.k.Begin(r.sit, week.Add(2*time.Minute)) {
		t.Errorf("does not go on: %v", r.said)
	}
}

func TestHypervisorThatDoesNotGoDown(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	now := r.updated()
	if !r.k.RestartNow(r.sit, now) || r.k.Phase() != Asked {
		t.Fatal("must ask")
	}
	r.looks(now, 21) // guests may take their time
	r.result(Restarting, "")
	r.looks(now.Add(21*time.Minute), 2)
	r.result(Failed, "the host did not restart")
	if b := r.k.Unsettled(); b == nil || !b.Restart {
		t.Errorf("%+v", b)
	}
}

// Bad packages without a restart: the other one must know, but the next good update ends it.
func TestBadUpdateEndsByItself(t *testing.T) {
	r := newRestarting(t, onHypervisor())
	r.scan(r.at, false, "a=1>2")
	if !r.k.Begin(r.sit, r.at) {
		t.Fatal("did not begin")
	}
	r.k.End("node1", Installed, nil, r.at.Add(time.Minute))
	r.sit.Sick = true
	r.looks(r.at.Add(time.Minute), checkTime+1)
	r.result(Unhealthy, "")
	if b := r.k.Unsettled(); b == nil || b.Restart {
		t.Fatalf("%+v", b)
	}
	r.sit.Sick = false
	next := r.at.AddDate(0, 0, 1)
	r.scan(next, false, "a=2>3")
	if !r.k.Begin(r.sit, next) {
		t.Fatalf("holds: %v", r.said)
	}
	r.k.End("node1", Installed, nil, next.Add(time.Minute))
	r.scan(next.Add(2*time.Minute), false)
	r.looks(next.Add(time.Minute), steady)
	r.result(OK, "")
	if b := r.k.Unsettled(); b != nil {
		t.Errorf("%+v", b)
	}
}

func TestSamePackagesAsTheOther(t *testing.T) {
	c := conf(t)
	c.Group = []string{"hv1", "hv2"}
	s := host{at: evening, updates: []string{"incus=1>2"}}.scan(t)
	decide := func(bad ...string) Plan {
		return c.Decide(s, nil, Situation{Host: "hv2", Peers: []protocol.Heartbeat{{Host: "hv1", Healthy: true, Timestamp: evening,
			Machine: &protocol.Machine{Bad: &protocol.Target{Packages: bad}}}}}, evening)
	}
	if p := decide("incus 2"); p.Decision != Hold || !strings.Contains(strings.Join(p.Reasons, ";"), "peer hv1 went wrong with incus 2") {
		t.Errorf("%+v", p)
	}
	if p := decide("incus 1", "x 2"); p.Decision != Update {
		t.Errorf("%+v", p)
	}
}

// What is new must not reach a node.
func TestNodesStayAsTheyWere(t *testing.T) {
	r := newRestarting(t, nil)
	now := r.back("")
	r.sit.Sick = true
	r.looks(now, checkTime+2)
	r.result(Unhealthy, "")
	data, err := os.ReadFile(r.cfg.StateFile)
	if err != nil || strings.Contains(string(data), `"bad"`) || strings.Contains(string(data), `"kernel"`) || r.k.Unsettled() != nil {
		t.Errorf("%s %v", data, err)
	}
	week := r.at.AddDate(0, 0, 7)
	r.sit.Sick = false
	r.scan(week, false, "b=1>2")
	if !r.k.Begin(r.sit, week) {
		t.Errorf("a node holds: %v", r.said)
	}
}
