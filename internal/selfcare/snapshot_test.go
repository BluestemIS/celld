package selfcare

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
)

func withSnapshot(t *testing.T, at time.Time) *nightly {
	n := newNightly(t)
	n.cfg.Snapshot = true
	n.start()
	n.scan(at, "a=1>2", "b=1>2")
	if !n.k.Begin(n.sit, at) || n.k.Request() == "" {
		t.Fatal("does not begin with a request")
	}
	return n
}

// owes gives the newest report, or nil.
func (n *nightly) owes(now time.Time) *Owed {
	if l := n.k.Owes(now); len(l) > 0 {
		return &l[len(l)-1]
	}
	return nil
}

func TestReportToTheWarden(t *testing.T) {
	at := night.Add(5 * time.Minute)
	end := at.Add(5 * time.Minute)
	for name, c := range map[string]struct {
		err     error
		end     End
		left    []string // nil: no new scan
		sick    bool
		healthy bool
		result  string
	}{
		"good":                       {nil, Installed, []string{}, false, true, OK},
		"service broken":             {nil, Installed, []string{}, true, false, Unhealthy},
		"half":                       {errors.New("exit 1"), Broken, []string{"b=1>2"}, false, false, Failed},
		"nothing installed":          {errors.New("exit 1"), Broken, []string{"a=1>2", "b=1>2"}, false, true, Failed},
		"nothing installed and sick": {errors.New("exit 1"), Broken, []string{"a=1>2", "b=1>2"}, true, false, Unhealthy},
		"no scan":                    {nil, Installed, nil, false, false, Failed},
		"nobody saw the end":         {errors.New("no answer"), NoAnswer, []string{}, false, true, OK},
	} {
		t.Run(name, func(t *testing.T) {
			n := withSnapshot(t, at)
			id := n.k.Request()
			if err := n.k.HasSnapshot(); err != nil {
				t.Fatal(err)
			}
			n.k.End("node1", c.end, c.err, end)
			if n.owes(end) != nil {
				t.Error("reports before the check")
			}
			if c.left != nil {
				n.scan(end.Add(time.Second), c.left...)
			}
			if c.sick {
				n.sit.Sick, n.sit.Holds = true, []string{"own service unhealthy"}
			}
			n.looks(end, undoTime+1)
			n.result(c.result, "")
			o := n.owes(end.Add(20 * time.Minute))
			if o == nil || o.Healthy != c.healthy || o.Request != id {
				t.Fatalf("owes %+v", o)
			}
			n.start() // the report outlives the node
			if o := n.owes(end.Add(20 * time.Minute)); o == nil || o.Healthy != c.healthy {
				t.Fatalf("after a restart owes %+v", o)
			}
			n.k.Answered("another")
			if n.owes(end.Add(20*time.Minute)) == nil {
				t.Error("the answer to another request counts")
			}
			n.k.Answered(id)
			if n.owes(end.Add(20*time.Minute)) != nil {
				t.Error("still owes")
			}
		})
	}
}

func TestPauseIsNotSickness(t *testing.T) {
	at := night.Add(5 * time.Minute)
	n := withSnapshot(t, at)
	_ = n.k.HasSnapshot()
	n.k.End("node1", Installed, nil, at)
	n.scan(at.Add(time.Second))
	n.sit.Holds = []string{"paused: x"}
	n.looks(at, 4)
	n.result(OK, "")
	if o := n.owes(at.Add(5 * time.Minute)); o == nil || !o.Healthy {
		t.Errorf("a pause must not undo a good update: %+v", o)
	}
}

func TestRefusedSnapshot(t *testing.T) {
	at := night.Add(5 * time.Minute)
	n := withSnapshot(t, at)
	n.k.End("node1", Refused, errors.New("no answer from the Warden"), at.Add(2*time.Minute))
	o := n.owes(at.Add(3 * time.Minute))
	if o == nil || !o.Healthy {
		t.Fatalf("a snapshot whose answer got lost must not bring the host back: %+v", o)
	}
	n.k.Answered(o.Request)
	if n.owes(at.Add(3*time.Minute)) != nil {
		t.Error("still owes")
	}
	if !n.k.Begin(n.sit, at.Add(20*time.Minute)) || n.k.Request() == o.Request {
		t.Error("does not try again with a new request")
	}
	n.k.End("node1", Refused, errors.New("no answer from the Warden"), at.Add(2*time.Minute))
	if n.owes(at.Add(3*time.Minute+owedFor)) != nil {
		t.Error("reports for ever")
	}
}

// inWindow lets the minutes of a window pass, with a node that waits 90 seconds for the Warden. answers tells whether the
// nth request, from 0, gets a snapshot. It returns when each request was made.
func (n *nightly) inWindow(from, to time.Time, answers func(int) bool) (asked []time.Time) {
	for now := from; now.Before(to); now = now.Add(5 * time.Second) {
		n.scan(now, "a=1>2")
		n.k.Owes(now)
		if !n.k.Begin(n.sit, now) {
			continue
		}
		asked = append(asked, now)
		if answers(len(asked) - 1) {
			if err := n.k.HasSnapshot(); err != nil {
				n.t.Fatal(err)
			}
			return asked
		}
		now = now.Add(90 * time.Second)
		n.k.End("node1", Refused, errors.New("no answer from the Warden on hv2"), now)
	}
	return asked
}

func usualWindow(t *testing.T) (n *nightly, start, end time.Time) {
	n = newNightly(t)
	n.cfg.Snapshot, n.cfg.WindowStart, n.cfg.WindowEnd = true, "22:25", "23:54"
	n.start()
	start, end = n.k.cfg.window(night)
	return n, start, end
}

// The usual window has 89 minutes, and no update may start in the last 60.
func TestLostRequestCostsMinutes(t *testing.T) {
	n, start, end := usualWindow(t)
	asked := n.inWindow(start, end, func(i int) bool { return i == 1 })
	if len(asked) != 2 {
		t.Fatalf("asked %v\n%s", asked, strings.Join(n.said, "\n"))
	}
	if d := asked[1].Sub(asked[0]); d > 12*time.Minute {
		t.Errorf("the next request came after %s", d)
	} else {
		t.Logf("the next request came after %s", d)
	}
	if o := n.owes(asked[1]); o != nil {
		t.Errorf("the Warden has made a snapshot, so no earlier one is open: %+v", o)
	}
	// By then nobody accepts the lost one any more.
	if d := time.Duration(againAfter) * time.Minute; d <= envelope.TTL+envelope.Skew {
		t.Errorf("asks again after %s", d)
	}
}

func TestNoWardenAllNight(t *testing.T) {
	never := func(int) bool { return false }
	n, start, end := usualWindow(t)
	if asked := n.inWindow(start, end, never); len(asked) != maxLost {
		t.Errorf("asked %v", asked)
	}
	if !strings.Contains(strings.Join(n.said, "\n"), "refused: no answer from the Warden on hv2") {
		t.Error(n.said)
	}

	// A long window: it stops asking and says why, until the first request is given up.
	n = newNightly(t)
	n.cfg.Snapshot = true
	n.start()
	start, _ = n.k.cfg.window(night)
	asked := n.inWindow(start, start.Add(owedFor), never)
	if len(asked) != maxLost {
		t.Errorf("asked %v", asked)
	}
	if !strings.Contains(strings.Join(n.said, "\n"), "hold: the Warden has not answered 3 requests for a snapshot") {
		t.Error(strings.Join(n.said, "\n"))
	}
	n.start() // a restart of the node forgets none of them
	if l := n.k.Owes(start.Add(owedFor)); len(l) != maxLost || n.k.Begin(n.sit, start.Add(owedFor)) {
		t.Errorf("owes %+v", l)
	}
}

// The Warden refuses the second request because it has a snapshot for the first. The report for the first goes on.
func TestRefusalKeepsTheEarlierReport(t *testing.T) {
	n, start, _ := usualWindow(t)
	n.inWindow(start, start.Add(5*time.Minute), func(int) bool { return false })
	first := n.owes(start.Add(5 * time.Minute)).Request
	at := start.Add(15 * time.Minute)
	n.scan(at, "a=1>2")
	if !n.k.Begin(n.sit, at) {
		t.Fatal("does not ask again")
	}
	second := n.k.Request()
	n.k.End("node1", Refused, errors.New("an earlier recovery is armed"), at)
	n.k.Answered(second)
	if l := n.k.Owes(at); len(l) != 1 || l[0].Request != first || !l[0].Healthy {
		t.Errorf("owes %+v", l)
	}
}

// Something was granted but not used. The Warden knows this request, so its answer to the report is worth waiting for.
func TestGrantedReportHolds(t *testing.T) {
	at := night.Add(5 * time.Minute)
	n := withSnapshot(t, at)
	if err := n.k.HasSnapshot(); err != nil {
		t.Fatal(err)
	}
	n.k.End("node1", Refused, errors.New("the executor says no"), at)
	if n.k.Begin(n.sit, at.Add(20*time.Minute)) {
		t.Error("begins while the Warden has a snapshot that it may go back to")
	}
}

func TestBackInTheSnapshot(t *testing.T) {
	at := night.Add(5 * time.Minute)
	n := withSnapshot(t, at)
	n.start() // from the state in the snapshot, which was saved before the Warden made it
	n.result(Failed, "went back to its snapshot")
	if o := n.owes(time.Now()); o == nil || !o.Healthy {
		t.Errorf("%+v", o)
	}
	n.k.Answered(n.k.Request())
	n.k.again = time.Time{}
	if n.k.Begin(n.sit, at.Add(5*time.Minute)) {
		t.Error("the same update again in the same night")
	}
}

func TestSnapshotNeedsTime(t *testing.T) {
	n := newNightly(t)
	n.cfg.Snapshot = true
	n.start()
	_, end := n.k.cfg.window(night.Add(time.Minute))
	late := end.Add(-UndoAfter)
	n.scan(late, "a=1>2")
	if n.k.Begin(n.sit, late) {
		t.Error("the Warden could still go back after the window")
	}
}
