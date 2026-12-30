package selfcare

import (
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

// day is a time on the evening of these tests.
func day(h, m int) time.Time { return time.Date(2026, 3, 9, h, m, 0, 0, time.Local) }

// pair has the windows of the two hosts with a broker that restart themselves: node1 20:15 to 22:00, node2 22:15 to 23:55.
func pair(t *testing.T) (node1, node2 *nightly) {
	one := func(name, start, end string) *nightly {
		n := newNightly(t)
		n.cfg.WindowStart, n.cfg.WindowEnd, n.cfg.Group, n.sit.Host = start, end, []string{"node1", "node2"}, name
		n.cfg.StateFile += "." + name
		n.start()
		return n
	}
	return one("node1", "20:15", "22:00"), one("node2", "22:15", "23:55")
}

func (n *nightly) hears(now time.Time, others ...*nightly) {
	n.sit.Peers = nil
	for _, o := range others {
		n.sit.Peers = append(n.sit.Peers, protocol.Heartbeat{Host: o.sit.Host, Healthy: true, Timestamp: now, Care: o.k.Care()})
	}
}

// goesWrong lets node1 install a at 20:31 and end with a sick app and a failed unit that was fine before.
func goesWrong(t *testing.T, node1, node2 *nightly) {
	t.Helper()
	node1.scan(day(20, 0), "a=1>2")
	node2.scan(day(20, 0))
	node2.k.Tick(node2.sit, day(20, 1))
	node1.hears(day(20, 1), node2)
	node1.k.Tick(node1.sit, day(20, 1))
	node1.hears(day(20, 31), node2)
	if !node1.k.Begin(node1.sit, day(20, 31)) {
		t.Fatal("node1 does not begin", node1.said)
	}
	node1.k.End("node1", Installed, nil, day(20, 35))
	node1.scan(day(20, 36))
	node1.sit.Sick, node1.sit.Failed = true, []string{"other.service"}
	node1.looks(day(20, 35), checkTime+1)
	node1.result(Unhealthy, "")
}

func TestGroupRemembersABadUpdate(t *testing.T) {
	node1, node2 := pair(t)
	goesWrong(t, node1, node2)
	node1.sit.Sick = false // but the unit is still down, which nobody watches
	node1.scan(day(22, 35))
	node1.looks(day(22, 36), 40)
	if c := node1.k.Care(); c.Update != Unhealthy {
		t.Errorf("forgotten with the next plan: %+v", c)
	}
	node2.scan(day(22, 40), "a=1>2")
	node2.hears(day(23, 0), node1)
	if node2.k.Begin(node2.sit, day(23, 0)) {
		t.Fatal("does the same to the second broker")
	}
	if !strings.Contains(node2.k.waits, "the update of peer node1 went wrong") {
		t.Error(node2.k.waits)
	}
	node1.start() // it outlives the node
	if c := node1.k.Care(); c.Update != Unhealthy || !strings.Contains(node1.k.Text(), "the group of this host waits") {
		t.Errorf("%+v\n%s", c, node1.k.Text())
	}

	// Somebody repairs the unit. Nothing is left to install, so no later update can show that all is well.
	node1.sit.Failed = nil
	node1.scan(day(23, 10))
	node1.looks(day(23, 10), checkTime-1)
	if node1.k.Care().Update == "" {
		t.Error("one good look is not enough")
	}
	node1.looks(day(23, 40), 1)
	if c := node1.k.Care(); c.Update != "" {
		t.Errorf("%+v", c)
	}
}

func TestLaterUpdateEndsABadOne(t *testing.T) {
	node1, node2 := pair(t)
	goesWrong(t, node1, node2)
	next := func(m int) time.Time { return day(20, m).AddDate(0, 0, 1) }
	node1.sit.Sick = false
	node1.scan(next(0), "b=1>2")
	node1.k.Tick(node1.sit, next(1))
	node1.hears(next(31), node2)
	if !node1.k.Begin(node1.sit, next(31)) {
		t.Fatal("a bad night must not keep the host itself from the next", node1.said)
	}
	node1.k.End("node1", Installed, nil, next(33))
	node1.scan(next(34))
	node1.looks(next(33), steady)
	node1.result(OK, "")
	node1.scan(next(34).Add(3 * time.Hour))
	node1.k.Tick(node1.sit, next(35).Add(3*time.Hour))
	if c := node1.k.Care(); c.Update != "" || node1.k.st.Wrong != nil {
		t.Errorf("%+v", c)
	}
}

// Whatever happens, nobody waits for ever, and a person can end it at once.
func TestBadUpdateEnds(t *testing.T) {
	node1, node2 := pair(t)
	goesWrong(t, node1, node2)
	for d := 1; d < 7; d++ {
		node1.k.Tick(node1.sit, day(12, 0).AddDate(0, 0, d))
		if node1.k.Care().Update != Unhealthy {
			t.Fatalf("over after %d days", d)
		}
	}
	node1.k.Tick(node1.sit, day(23, 0).AddDate(0, 0, 7))
	if node1.k.st.Wrong != nil {
		t.Error("still there after a week")
	}

	node1, node2 = pair(t)
	goesWrong(t, node1, node2)
	if err := node1.cfg.Settle("removed the unit"); err != nil {
		t.Fatal(err)
	}
	node1.looks(day(21, 30), 1) // still in the window, so there is no new plan
	if c := node1.k.Care(); c.Update != OK || c.Decision != None {
		t.Errorf("the group still waits: %+v", c)
	}
	node2.scan(day(22, 20), "a=1>2")
	node2.hears(day(22, 21), node1)
	if !node2.k.Begin(node2.sit, day(22, 21)) {
		t.Error("the next one does not begin", node2.k.waits)
	}
	node1.start() // it outlives the node
	if c := node1.k.Care(); c.Update != OK {
		t.Errorf("%+v", c)
	}
	node1.scan(day(22, 35))
	node1.looks(day(22, 35), 1)
	if c := node1.k.Care(); c.Update != "" {
		t.Errorf("%+v", c)
	}

	// Every night bad: the week counts from the first one.
	node1, node2 = pair(t)
	goesWrong(t, node1, node2)
	since := node1.k.st.Wrong.Since
	node1.k.noteWrong(&Attempt{Result: Unhealthy}, false, day(21, 0).AddDate(0, 0, 3))
	if !node1.k.st.Wrong.Since.Equal(since) {
		t.Error("each bad night makes the others wait longer")
	}
	// One that installed nothing neither hurts nor heals.
	node1.k.noteWrong(&Attempt{Result: Failed}, true, day(21, 0).AddDate(0, 0, 4))
	if node1.k.st.Wrong == nil {
		t.Error("forgotten")
	}
	node2.k.noteWrong(&Attempt{Result: Failed}, true, day(23, 0))
	if node2.k.st.Wrong != nil {
		t.Error("nothing was hurt")
	}
}

func TestTurnOnlyBeforeTheEndOfTheWindow(t *testing.T) {
	node1, node2 := pair(t)
	plan := func(n, other *nightly, now time.Time, updates ...string) *protocol.Care {
		n.scan(now, updates...)
		n.hears(now, other)
		n.k.next = time.Time{}
		n.k.Tick(n.sit, now)
		return n.k.Care()
	}
	plan(node2, node1, day(12, 0))
	c := plan(node1, node2, day(12, 0), "a=1>2")
	if !c.WindowStart.Equal(day(20, 15)) || !c.WindowEnd.Equal(day(22, 0)) {
		t.Errorf("window %s to %s", c.WindowStart, c.WindowEnd)
	}
	if c := plan(node2, node1, day(12, 1), "a=1>2"); len(c.After) != 1 {
		t.Errorf("node1 comes first in the evening: %+v", c)
	}

	// New packages after the window of node1 are for its next evening.
	c = plan(node1, node2, day(22, 40), "c=1>2")
	if c.Decision != Update || !c.WindowStart.Equal(day(20, 15).AddDate(0, 0, 1)) {
		t.Fatalf("%+v", c)
	}
	node2.scan(day(22, 40), "a=1>2", "c=1>2")
	node2.hears(day(22, 41), node1)
	if node2.k.cfg.Decide(node2.pending(), nil, node2.sit, day(22, 41)).After != nil {
		t.Error("waits for the next evening of node1")
	}
	old := node2.sit.Peers[0].Care
	was := *old
	old.WindowStart, old.WindowEnd = time.Time{}, time.Time{}
	if node2.k.Begin(node2.sit, day(22, 41)) {
		t.Error("an older release does not say when, so it goes first as before")
	}
	*old = was
	if !node2.k.Begin(node2.sit, day(22, 43)) {
		t.Error("skips the night", node2.k.waits)
	}
}

func (n *nightly) pending() Scan {
	s, err := ReadScan(n.cfg.ScanFile)
	if err != nil {
		n.t.Fatal(err)
	}
	return s
}

// The hypervisors have the same window, so the first in the group goes first until the window is over.
func TestTurnsInOneWindow(t *testing.T) {
	c := conf(t)
	c.WindowStart, c.WindowEnd, c.Group = "05:00", "06:00", []string{"hv1", "hv2"}
	today := func(h, m int) time.Time { return time.Date(2026, 3, 10, h, m, 0, 0, time.Local) }
	for at, waits := range map[time.Time]bool{today(3, 30): true, today(5, 10): true, today(6, 5): true} {
		first, last := c.window(at)
		if at.After(last) { // both plan for the next morning
			first, last = c.window(at.AddDate(0, 0, 1))
		}
		s := host{at: at, updates: []string{"x=1>2"}}.scan(t)
		p := c.Decide(s, nil, Situation{Host: "hv2", Peers: []protocol.Heartbeat{{Host: "hv1", Healthy: true, Timestamp: at,
			Care: &protocol.Care{Decision: Update, WindowStart: first, WindowEnd: last}}}}, at)
		if (len(p.After) == 1) != waits {
			t.Errorf("%s: %+v", at, p)
		}
	}

	// A host that is new makes its first plan inside the window, and has its turn in it.
	n := newNightly(t)
	n.start()
	n.k.st.Plan = nil
	at := night.Add(5 * time.Minute)
	n.scan(at, "a=1>2")
	if !n.k.Begin(n.sit, at) {
		t.Fatal("did not begin")
	}
	if start, _ := n.k.cfg.window(at); !n.k.Care().WindowStart.Equal(start) {
		t.Errorf("%+v", n.k.Care())
	}
}
