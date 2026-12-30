package budget

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func open(path string, c *clock) *Ledger {
	l := Open(path)
	l.now = func() time.Time { return c.t }
	return l
}

func setup(t *testing.T) (string, *clock) {
	return filepath.Join(t.TempDir(), "sub", "budgets.json"), &clock{time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
}

func want(t *testing.T, what string, err error, text string) {
	t.Helper()
	if text == "" && err != nil || text != "" && (err == nil || !strings.Contains(err.Error(), text)) {
		t.Errorf("%s: got %v, want %q", what, err, text)
	}
}

func TestLimits(t *testing.T) {
	path, c := setup(t)
	ch := Charge{Key: "a", Max: 3, Window: time.Hour, Gap: time.Minute}
	for i := 0; i < 3; i++ {
		l := open(path, c) // a new program each time
		want(t, "check", l.Check(ch), "")
		want(t, "check counts nothing", l.Check(ch), "")
		want(t, "spend", l.Spend(ch), "")
		want(t, "at once", l.Spend(ch), "cooldown")
		c.add(59 * time.Second)
		want(t, "just before", l.Spend(ch), "cooldown")
		c.add(time.Second)
	}
	l := open(path, c)
	want(t, "fourth", l.Check(ch), "limit (3")
	want(t, "fourth", l.Spend(ch), "limit (3")
	want(t, "other key", l.Spend(Charge{Key: "b", Max: 1, Window: time.Hour}), "")
	c.add(57*time.Minute - time.Second)
	want(t, "first still counts", l.Spend(ch), "limit")
	c.add(time.Second)
	want(t, "first is an hour old", l.Spend(ch), "")
	want(t, "only one was free", l.Check(Charge{Key: "a", Max: 3, Window: time.Hour}), "limit")
}

// If one limit of an action is reached, none of the others is used.
func TestAllOrNothing(t *testing.T) {
	path, c := setup(t)
	l := open(path, c)
	day, unit := Charge{Key: "day", Max: 2, Window: 24 * time.Hour}, Charge{Key: "u", Gap: time.Hour}
	want(t, "first", l.Spend(day, unit), "")
	for i := 0; i < 5; i++ {
		want(t, "unit waits", l.Spend(day, unit), "u: cooldown")
	}
	want(t, "day has one left", l.Spend(day), "")
	want(t, "day is used up", l.Spend(day), "day: limit")
}

func TestClock(t *testing.T) {
	path, c := setup(t)
	ch := Charge{Key: "a", Max: 2, Window: time.Hour}
	c.add(24 * 365 * time.Hour)
	l := open(path, c)
	want(t, "wrong year", l.Spend(ch), "")
	want(t, "wrong year", l.Spend(ch), "")
	c.add(-24 * 365 * time.Hour)
	for _, l := range []*Ledger{l, open(path, c)} {
		want(t, "still used up", l.Check(ch), "limit")
	}
	c.add(time.Hour + time.Second)
	want(t, "free after an hour, not after a year", open(path, c).Check(ch), "")
}

func TestLostAndDamagedFile(t *testing.T) {
	path, c := setup(t)
	ch := Charge{Key: "a", Max: 2, Window: time.Hour}
	l := open(path, c)
	want(t, "first", l.Spend(ch), "")
	old, _ := os.ReadFile(path)
	want(t, "second", l.Spend(ch), "")
	_ = os.WriteFile(path, old, 0o600)
	want(t, "older file", l.Spend(ch), "limit")
	_ = os.Remove(path)
	want(t, "no file", l.Spend(ch), "limit")
	for _, bad := range []string{"", "null", "{", `{"a":1}`, "[]"} {
		_ = os.WriteFile(path, []byte(bad), 0o600)
		for _, l := range []*Ledger{l, open(path, c)} {
			want(t, "damaged "+bad, l.Spend(Charge{Key: "new"}), "damaged")
			if !strings.Contains(l.Metrics("x"), "} 0") {
				t.Error("not reported")
			}
		}
		if now, _ := os.ReadFile(path); string(now) != bad {
			t.Error("damaged file was replaced")
		}
	}
	_ = os.Remove(path)
	want(t, "repaired", l.Spend(Charge{Key: "new"}), "")
	if !strings.Contains(l.Metrics("x"), "} 1") {
		t.Error("still reported")
	}
	var none *Ledger
	want(t, "no ledger", none.Spend(ch), "no budget")
	// A place that cannot be written.
	want(t, "no directory", open(filepath.Join(path, "x"), c).Spend(ch), "cannot be counted")
}

// Many programs at once never get more than the limit.
func TestParallel(t *testing.T) {
	path, _ := setup(t)
	var got atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l := Open(path)
			for j := 0; j < 5; j++ {
				if l.Spend(Charge{Key: "a", Max: 7, Window: time.Hour}) == nil {
					got.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got.Load() != 7 {
		t.Errorf("%d uses, limit 7", got.Load())
	}
}

func TestForget(t *testing.T) {
	path, c := setup(t)
	l := open(path, c)
	want(t, "old", l.Spend(Charge{Key: "removed-unit"}), "")
	want(t, "long gap", l.Spend(Charge{Key: "a", Gap: 3 * time.Hour, Window: time.Hour, Max: 9}), "")
	c.add(2 * time.Hour)
	want(t, "gap longer than the window", l.Check(Charge{Key: "a", Gap: 3 * time.Hour, Window: time.Hour, Max: 9}), "cooldown")
	c.add(forget)
	want(t, "new", l.Spend(Charge{Key: "a"}), "")
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "removed") || strings.Count(string(data), ",") != 0 {
		t.Errorf("kept: %s", data)
	}
}

// Nobody has asked for a budget yet, and the metric is right all the same.
func TestMetricsWithoutUse(t *testing.T) {
	usable := func(l *Ledger, want string) {
		t.Helper()
		if m := l.Metrics("ai"); !strings.HasSuffix(m, `rhizod_budget_usable{role="ai"} `+want+"\n") {
			t.Errorf("want %s: %s", want, m)
		}
	}
	path, c := setup(t)
	l := open(path, c)
	usable(l, "1")
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		t.Error("looking has made the directory")
	}
	want(t, "first", l.Spend(Charge{Key: "a"}), "")
	good, _ := os.ReadFile(path)
	_ = os.WriteFile(path, []byte("{"), 0o600)
	usable(l, "0")
	usable(open(path, c), "0")
	_ = os.WriteFile(path, good, 0o600)
	usable(l, "1")

	if os.Getuid() == 0 {
		t.Skip("root may write everywhere")
	}
	dir := filepath.Dir(path)
	_ = os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	usable(l, "0")
	want(t, "check", l.Check(Charge{Key: "a"}), "cannot be counted") // the lock is there, so only writing would fail
	want(t, "spend", l.Spend(Charge{Key: "a"}), "cannot be counted")
	usable(l, "0")
	_ = os.Chmod(dir, 0o700)
	usable(l, "1")
	_ = os.Chmod(path+".lock", 0o400) // made by another user
	usable(l, "0")
	_ = os.Chmod(path+".lock", 0o600)
	usable(l, "1")
	if now, _ := os.ReadFile(path); string(now) != string(good) {
		t.Errorf("changed: %s", now)
	}
}
