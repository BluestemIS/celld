package selfcare

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLeftOutIsNoReasonToGoBack(t *testing.T) {
	at, end := night.Add(5*time.Minute), night.Add(10*time.Minute)
	n := withSnapshot(t, at)
	if err := n.k.HasSnapshot(); err != nil {
		t.Fatal(err)
	}
	n.k.End("node1", Installed, nil, end)
	n.scan(end.Add(time.Second), "b=1>2")
	n.looks(end, steady)
	n.result(Failed, "1 of 2 installed; not installed: b")
	if o := n.owes(end.Add(5 * time.Minute)); o == nil || !o.Healthy {
		t.Errorf("the other package would never stay: %+v", o)
	}
	if c := n.k.Care(); c.Update != OK || c.Left != 1 || c.Decision != None || n.k.st.Wrong != nil {
		t.Errorf("nothing went wrong that concerns the others: %+v", c)
	}

	// Nobody saw how the installer ended, or it is not known because an older release wrote the state.
	for name, change := range map[string]func(*nightly){
		"no answer": func(n *nightly) { n.k.End("node1", NoAnswer, errors.New("no answer"), end) },
		"old state": func(n *nightly) { n.k.End("node1", Installed, nil, end); n.k.st.Update.Clean = false },
		"node restarted": func(n *nightly) {
			n.k.st.Update.HasSnapshot = true
			n.k.keep()
			n.start()
			n.k.st.Update.Ended = end
		},
	} {
		n := withSnapshot(t, at)
		_ = n.k.HasSnapshot()
		change(n)
		n.scan(end.Add(time.Second), "b=1>2")
		n.looks(end, undoTime+1)
		n.result(Failed, "not installed: b")
		if o := n.owes(end.Add(12 * time.Minute)); o == nil || o.Healthy {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

func TestLeftOutDoesNotStopTheRestart(t *testing.T) {
	r := newRestarting(t, nil)
	night := func(d int) (at time.Time) {
		at = r.at.AddDate(0, 0, d)
		r.scan(at, true, "a=1>2", "locked=1>2")
		if !r.k.Begin(r.sit, at) {
			t.Fatal("did not begin", r.said)
		}
		r.k.End("node1", Installed, nil, at.Add(time.Minute))
		r.scan(at.Add(2*time.Minute), true, "locked=1>2")
		r.looks(at.Add(time.Minute), steady)
		return at
	}
	at := night(0)
	r.result(Restarting, "1 of 2 installed; not installed: locked")
	now := r.restart(at.Add(8 * time.Minute))
	r.scan(now.Add(time.Minute), false, "locked=1>2")
	r.looks(now, steady)
	r.result(Failed, "1 of 2 installed; not installed: locked; the host has restarted")
	if n := strings.Count(r.k.st.Update.Detail, "not installed"); n != 1 {
		t.Errorf("says it %d times: %s", n, r.k.st.Update.Detail)
	}
	if c := r.k.Care(); c.Update != OK || c.Left != 1 {
		t.Errorf("%+v", c)
	}

	// The next night the restart does not help. After that it does not restart any more.
	at = night(1)
	now = r.restart(at.Add(8 * time.Minute))
	r.scan(now.Add(time.Minute), true, "locked=1>2")
	r.looks(now, checkTime+2)
	r.result(Failed, "but the scan still asks for a restart")
	if c := r.k.Care(); c.Update != Failed || c.Left != 0 {
		t.Errorf("%+v", c)
	}
	night(2)
	r.result(Failed, "the last restart did not help")

	// Refused all the time: what was left out is still said.
	r = newRestarting(t, nil)
	at = night(0)
	r.sit.Holds = []string{"paused: x"}
	r.looks(at.Add(5*time.Minute), againAfter+2)
	r.result(Failed, "not installed: locked; not restarted: paused: x")

	// Not if the installer failed.
	r = newRestarting(t, nil)
	r.scan(r.at, true, "a=1>2", "b=1>2")
	r.k.Begin(r.sit, r.at)
	r.k.End("node1", Broken, errors.New("exit 1"), r.at.Add(time.Minute))
	r.scan(r.at.Add(2*time.Minute), true, "b=1>2")
	r.looks(r.at.Add(time.Minute), steady)
	r.result(Failed, "exit 1")
}

// The other hypervisor must not stay away from packages that are in and did no harm.
func TestLeftOutOnAHypervisor(t *testing.T) {
	r := newRestarting(t, onHypervisor("tuesday"))
	r.scan(r.at, false, "a=1>2", "b=1>2")
	if !r.k.Begin(r.sit, r.at) {
		t.Fatal("did not begin")
	}
	r.k.End("node1", Installed, nil, r.at.Add(time.Minute))
	r.scan(r.at.Add(2*time.Minute), false, "b=1>2")
	r.looks(r.at.Add(time.Minute), steady)
	r.result(Failed, "not installed: b")
	if b := r.k.Unsettled(); b != nil || r.k.st.Wrong != nil {
		t.Errorf("%+v", b)
	}
	if c := r.k.Care(); c.Update != OK {
		t.Errorf("%+v", c)
	}
}

func TestScanThatHadBegunBefore(t *testing.T) {
	at, end := night.Add(5*time.Minute), night.Add(10*time.Minute)
	scan := func(n *nightly, began, at time.Time, updates ...string) {
		n.write(host{at: at, boot: evening, change: evening, updates: updates, extra: "patch_scan_started_timestamp_seconds " + unix(began) + "\n"})
	}
	begin := func() *nightly {
		n := newNightly(t)
		n.scan(at, "a=1>2", "b=1>2")
		if !n.k.Begin(n.sit, at) {
			t.Fatal("did not begin")
		}
		n.k.End("node1", Installed, nil, end)
		return n
	}
	n := begin()
	scan(n, end.Add(-time.Minute), end.Add(5*time.Second), "a=1>2", "b=1>2")
	n.looks(end, 5)
	n.result(Checking, "") // the list is from before the installation
	scan(n, end.Add(6*time.Minute), end.Add(7*time.Minute))
	n.looks(end.Add(7*time.Minute), 1)
	n.result(OK, "2 of 2 installed")

	// No other scan comes. What is no longer pending is installed all the same.
	n = begin()
	scan(n, end.Add(-time.Minute), end.Add(5*time.Second))
	n.looks(end, checkTime)
	n.result(Checking, "")
	n.looks(end.Add(checkTime*time.Minute), 1)
	n.result(OK, "2 of 2 installed")
	n = begin()
	scan(n, end.Add(-time.Minute), end.Add(5*time.Second), "a=1>2", "b=1>2")
	n.looks(end, checkTime+1)
	n.result(Failed, "no new package scan")
}

// The unit of the installer starts the scan as its last act, before the node hears of the end, and a scan has whole seconds.
func TestScanThatTheInstallerStarted(t *testing.T) {
	at, end := night.Add(5*time.Minute), night.Add(10*time.Minute).Add(527*time.Millisecond)
	for name, c := range map[string]struct {
		how    End
		err    error
		began  time.Duration
		left   []string
		result string
	}{
		"same second":   {Broken, errors.New("exit 1"), 0, []string{"a=1>2", "b=1>2"}, Failed},
		"a slow answer": {Broken, errors.New("exit 1"), -4 * time.Second, []string{"a=1>2", "b=1>2"}, Failed},
		"installed":     {Installed, nil, -time.Second, nil, OK},
	} {
		n := newNightly(t)
		n.scan(at, "a=1>2", "b=1>2")
		if !n.k.Begin(n.sit, at) {
			t.Fatal("did not begin")
		}
		n.k.End("node1", c.how, c.err, end)
		n.write(host{at: end.Add(3 * time.Second), boot: evening, change: evening, updates: c.left,
			extra: "patch_scan_started_timestamp_seconds " + unix(end.Add(c.began)) + "\n"})
		n.looks(end, steady)
		n.result(c.result, " of 2 installed")
		if n.k.st.Wrong != nil {
			t.Errorf("%s: the group must not wait for an update that has changed nothing: %+v", name, n.k.st.Wrong)
		}
	}
}
