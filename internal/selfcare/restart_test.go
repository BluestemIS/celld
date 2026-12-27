package selfcare

import (
	"errors"
	"os"
	"testing"
	"time"
)

// restarting is a night in which the update needs a restart. booted is when the host has started.
type restarting struct {
	*nightly
	at, booted time.Time
}

func newRestarting(t *testing.T, change func(*Config)) *restarting {
	r := &restarting{nightly: newNightly(t), at: night.Add(5 * time.Minute), booted: evening}
	r.cfg.Restart = true
	if change != nil {
		change(&r.cfg)
	}
	bootTime = func() (time.Time, error) { return r.booted, nil }
	t.Cleanup(func() { bootTime = BootTime })
	r.start()
	return r
}

func (r *restarting) scan(at time.Time, reboot bool, updates ...string) {
	r.t.Helper()
	text := host{at: at, boot: r.booted, change: evening, updates: updates, reboot: map[bool]int{true: 1}[reboot]}.text()
	if err := os.WriteFile(r.cfg.ScanFile, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// updated goes up to the point where the restart is due, and gives the time.
func (r *restarting) updated() time.Time {
	r.t.Helper()
	r.scan(r.at, false, "a=1>2")
	if !r.k.Begin(r.sit, r.at) {
		r.t.Fatal("did not begin")
	}
	if r.k.Request() != "" {
		if err := r.k.HasSnapshot(); err != nil {
			r.t.Fatal(err)
		}
	}
	end := r.at.Add(5 * time.Minute)
	r.k.End("node1", Installed, nil, end)
	r.scan(end.Add(time.Second), true)
	r.looks(end, steady)
	return end.Add(time.Duration(steady+r.cfg.notice()) * time.Minute)
}

// restart lets the host go down and come back at the time that it gives.
func (r *restarting) restart(now time.Time) time.Time {
	r.t.Helper()
	if !r.k.RestartNow(r.sit, now) || r.k.RestartNow(r.sit, now.Add(time.Minute)) {
		r.t.Fatal("must ask exactly once")
	}
	r.k.Tick(r.sit, now.Add(time.Minute))
	r.result(Restarting, "")
	r.booted = now.Add(90 * time.Second)
	r.start()
	return now.Add(2 * time.Minute)
}

func TestRestartAfterAnUpdate(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		r := newRestarting(t, func(c *Config) { c.Snapshot = snapshot })
		now := r.updated()
		r.result(Restarting, "1 of 1 installed")
		if c := r.k.Care(); c.Update != Restarting || c.Decision == None {
			t.Errorf("the others must see it: %+v", c)
		}
		if r.owes(now) != nil {
			t.Error("the Warden must wait for the check after the restart")
		}
		now = r.restart(now)
		r.looks(now, 5)
		r.result(Checking, "") // the scan is from before the restart
		r.scan(now.Add(5*time.Minute), false)
		r.looks(now.Add(5*time.Minute), 1)
		r.result(OK, "1 of 1 installed; the host has restarted")
		if o := r.owes(now.Add(7 * time.Minute)); (o != nil) != snapshot || o != nil && !o.Healthy {
			t.Errorf("snapshot %v: owes %+v", snapshot, o)
		}
		if c := r.k.Care(); c.Update != OK || c.Decision != None {
			t.Errorf("%+v", c)
		}
		if r.k.RestartNow(r.sit, now.Add(10*time.Minute)) || r.k.Begin(r.sit, now.Add(20*time.Minute)) {
			t.Error("again in the same night")
		}
	}
}

func TestRestartOnly(t *testing.T) {
	r := newRestarting(t, nil)
	r.scan(r.at, true)
	if !r.k.Begin(r.sit, r.at) || r.k.Installs() {
		t.Fatal("must begin, without packages")
	}
	r.k.End("node1", Installed, nil, r.at.Add(time.Second))
	r.result(Restarting, "") // without waiting for another scan
	if r.k.RestartNow(r.sit, r.at.Add(30*time.Second)) {
		t.Error("nobody has seen yet that it restarts")
	}
	now := r.restart(r.at.Add(2 * time.Minute))
	r.scan(now.Add(time.Minute), false)
	r.looks(now, steady+1)
	r.result(OK, "the host has restarted")

	r = newRestarting(t, func(c *Config) { c.Restart = false })
	r.scan(r.at, true)
	if r.k.Begin(r.sit, r.at) {
		t.Error("a host that must not restart began")
	}
}

func TestNoRestart(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"not allowed": func(c *Config) { c.Restart = false },
		"never":       func(c *Config) { c.NeverRestart = true },
	} {
		r := newRestarting(t, change)
		now := r.updated()
		r.result(OK, needsRestart)
		if r.k.RestartNow(r.sit, now) {
			t.Error(name)
		}
	}
	t.Run("refused", func(t *testing.T) {
		r := newRestarting(t, func(c *Config) { c.Snapshot = true })
		now := r.updated()
		for i := range againAfter {
			at := now.Add(time.Duration(i) * time.Minute)
			if !r.k.RestartNow(r.sit, at) {
				t.Fatalf("does not ask again after %d minutes", i)
			}
			r.k.NotRestarted("node1", errors.New("peer node2 is not heard"), at)
			r.result(Restarting, "")
		}
		r.looks(now.Add((againAfter-1)*time.Minute), 1)
		if r.k.RestartNow(r.sit, now.Add(againAfter*time.Minute)) {
			t.Error("asks for ever")
		}
		r.result(OK, "not restarted: peer node2 is not heard; "+needsRestart)
		if o := r.owes(now.Add(12 * time.Minute)); o == nil || !o.Healthy {
			t.Errorf("a good update must stay: %+v", o)
		}
	})
	t.Run("paused", func(t *testing.T) {
		r := newRestarting(t, nil)
		now := r.updated()
		r.sit.Holds = []string{"paused: x"}
		if r.k.RestartNow(r.sit, now) {
			t.Error("asks while the mesh is paused")
		}
		r.sit.Holds = nil
		if !r.k.RestartNow(r.sit, now.Add(time.Minute)) {
			t.Error("does not ask when the pause is over")
		}
	})
	t.Run("a service dies while it waits", func(t *testing.T) {
		r := newRestarting(t, func(c *Config) { c.Snapshot = true })
		now := r.updated()
		r.sit.Sick, r.sit.Holds = true, []string{"own service unhealthy"}
		if r.k.RestartNow(r.sit, now) {
			t.Error("asks although the host is not well")
		}
		r.looks(now, againAfter)
		r.result(Unhealthy, "own service unhealthy")
		if o := r.owes(now.Add(12 * time.Minute)); o == nil || o.Healthy {
			t.Errorf("the host must go back: %+v", o)
		}
	})
	t.Run("switched off meanwhile", func(t *testing.T) {
		r := newRestarting(t, nil)
		now := r.updated()
		r.cfg.Restart = false
		r.start()
		r.looks(now, 1)
		r.result(OK, needsRestart)
	})
	t.Run("nobody asks", func(t *testing.T) { // the cell only observes now
		r := newRestarting(t, nil)
		r.looks(r.updated(), againAfter)
		r.result(OK, needsRestart)
	})
	t.Run("somebody else restarts it", func(t *testing.T) {
		r := newRestarting(t, nil)
		now := r.updated()
		if !r.k.RestartNow(r.sit, now) {
			t.Fatal("does not ask")
		}
		r.k.NotRestarted("node1", errors.New("the executor was stopped"), now.Add(time.Second)) // on the way down
		r.booted = now.Add(time.Minute)
		r.start()
		r.looks(now.Add(time.Minute), 1)
		r.result(Checking, "")
	})
	t.Run("not from a scan of before the start", func(t *testing.T) {
		r := newRestarting(t, nil)
		r.scan(r.at, true)
		r.booted = r.at.Add(time.Minute)
		if r.k.Begin(r.sit, r.at.Add(2*time.Minute)) {
			t.Error("somebody has restarted it already")
		}
	})
	t.Run("not blind", func(t *testing.T) {
		r := newRestarting(t, nil)
		r.scan(r.at, false, "a=1>2")
		r.sit.Blind = "failed units unknown"
		if r.k.Begin(r.sit, r.at) {
			t.Error("began")
		}
	})
	t.Run("too late in the window", func(t *testing.T) {
		r := newRestarting(t, nil)
		_, end := r.k.cfg.window(r.at)
		r.at = end.Add(-50 * time.Minute)
		r.scan(r.at, false, "a=1>2")
		if !r.k.Begin(r.sit, r.at) {
			t.Fatal("did not begin")
		}
		done := end.Add(-restartRoom - time.Minute)
		r.k.End("node1", Installed, nil, done)
		r.scan(done.Add(time.Second), true)
		r.looks(done, steady)
		r.result(OK, "no time is left to restart; "+needsRestart)
	})
	t.Run("the snapshot does not wait", func(t *testing.T) {
		r := newRestarting(t, func(c *Config) { c.Snapshot = true })
		r.scan(r.at, false, "a=1>2")
		if !r.k.Begin(r.sit, r.at) || r.k.HasSnapshot() != nil {
			t.Fatal("did not begin")
		}
		done := r.at.Add(UndoAfter - undoRoom - time.Minute)
		r.k.End("node1", Installed, nil, done)
		r.scan(done.Add(time.Second), true)
		r.looks(done, steady)
		r.result(OK, "no time is left to restart")
	})
	t.Run("unhealthy after the update", func(t *testing.T) {
		r := newRestarting(t, nil)
		r.sit.Sick = true
		now := r.updated()
		r.looks(now, checkTime)
		r.result(Unhealthy, "")
	})
}

func TestRestartGoesWrong(t *testing.T) {
	for name, c := range map[string]struct {
		result, detail string
		healthy        bool
		run            func(*restarting, time.Time)
	}{
		"does not go down": {Failed, "did not restart", false, func(r *restarting, now time.Time) {
			if !r.k.RestartNow(r.sit, now) {
				r.t.Fatal("does not ask")
			}
			r.looks(now, 8)
		}},
		"does not go down, new cell": {Failed, "did not restart", false, func(r *restarting, now time.Time) {
			if !r.k.RestartNow(r.sit, now) {
				r.t.Fatal("does not ask")
			}
			r.start()
			r.looks(now, 8)
		}},
		"service stays away": {Unhealthy, "own service unhealthy", false, func(r *restarting, now time.Time) {
			now = r.restart(now)
			r.sit.Sick, r.sit.Holds = true, []string{"own service unhealthy"}
			r.scan(now.Add(time.Minute), false)
			r.looks(now, undoTime+2)
		}},
		"another unit fails": {Unhealthy, "failed since the restart: b.service", false, func(r *restarting, now time.Time) {
			now = r.restart(now)
			r.sit.Failed = []string{"a.service", "b.service"}
			r.scan(now.Add(time.Minute), false)
			r.looks(now, undoTime+2)
		}},
		"no scan": {Failed, "no new package scan", false, func(r *restarting, now time.Time) {
			r.looks(r.restart(now), undoTime+2)
		}},
		"the flag stays": {Failed, "still asks for a restart", true, func(r *restarting, now time.Time) {
			now = r.restart(now)
			r.scan(now.Add(time.Minute), true)
			r.looks(now, steady+2)
			r.result(Checking, "") // one scan is not enough
			r.looks(now, undoTime+2)
		}},
		"the mesh is not complete": {Unhealthy, "broker away", false, func(r *restarting, now time.Time) {
			now = r.restart(now)
			r.sit.Blind = "broker away"
			r.scan(now.Add(time.Minute), false)
			r.looks(now, undoTime+2)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRestarting(t, func(c *Config) { c.Snapshot = true })
			r.sit.Failed = []string{"a.service"} // since long ago
			c.run(r, r.updated())
			r.result(c.result, c.detail)
			if o := r.owes(r.at.Add(40 * time.Minute)); o == nil || o.Healthy != c.healthy {
				t.Errorf("owes %+v", o)
			}
		})
	}
}

// A restart that does not satisfy the scan is not repeated every night.
func TestRestartInVain(t *testing.T) {
	r := newRestarting(t, nil)
	now := r.restart(r.updated())
	r.scan(now.Add(time.Minute), true)
	r.looks(now, checkTime+2)
	r.result(Failed, "still asks")
	next := r.at.AddDate(0, 0, 1)
	r.scan(next, true)
	r.start()
	if r.k.Begin(r.sit, next) {
		t.Fatal("restarts again for the same reason")
	}
	at := next.Add(2 * time.Minute) // packages are still installed
	r.scan(at, true, "a=1>2")
	if !r.k.Begin(r.sit, at) {
		t.Fatal("no update")
	}
	r.k.End("node1", Installed, nil, at.Add(time.Minute))
	r.scan(at.Add(2*time.Minute), true)
	r.looks(at.Add(time.Minute), steady)
	r.result(OK, "the last restart did not help; "+needsRestart)
	next = next.AddDate(0, 0, 1)
	r.scan(next.Add(-time.Minute), false)
	r.k.Begin(r.sit, next.Add(-time.Minute))
	r.scan(next, true)
	if !r.k.Begin(r.sit, next.Add(time.Minute)) {
		t.Error("a new reason counts again")
	}
}
