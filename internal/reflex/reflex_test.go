package reflex

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/sensor"
)

type unit struct {
	mu    sync.Mutex
	since time.Time
	state func(age time.Duration) (string, error)
	looks int
}

func (u *unit) Restart(context.Context, string, string, bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.since, u.looks = time.Now(), 0
	return nil
}

func (u *unit) IsActive(context.Context, string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.looks++
	return u.state(time.Since(u.since))
}

// A unit may take its time to start. What ends the wait early is an answer, or a unit that will not come by itself.
func TestVerifyWaitsForTheStart(t *testing.T) {
	defer func(d time.Duration) { pollEvery = d }(pollEvery)
	pollEvery = 20 * time.Millisecond
	const settle, slow, limit = 40 * time.Millisecond, 300 * time.Millisecond, 700 * time.Millisecond
	is := func(s string) func(time.Duration) (string, error) {
		return func(time.Duration) (string, error) { return s, nil }
	}
	then := func(first, later string) func(time.Duration) (string, error) {
		return func(age time.Duration) (string, error) {
			if age < slow {
				return first, nil
			}
			return later, nil
		}
	}
	for name, c := range map[string]struct {
		state    func(time.Duration) (string, error)
		probe    func(age time.Duration) bool // nil: no probe
		limit    time.Duration
		ok       bool
		min, max time.Duration
	}{
		"at once":              {is("active"), nil, limit, true, settle, slow},
		"not ready at first":   {is("active"), func(a time.Duration) bool { return a > slow }, limit, true, slow, limit},
		"never ready":          {is("active"), func(time.Duration) bool { return false }, limit, false, limit - 2*pollEvery, 3 * limit},
		"activating for long":  {then("activating", "active"), nil, limit, true, slow, limit},
		"fails":                {is("failed"), nil, limit, false, settle, slow},
		"ends":                 {is("inactive"), nil, limit, false, settle, slow},
		"fails after a while":  {then("active", "failed"), func(time.Duration) bool { return false }, limit, false, slow, limit},
		"no limit is one look": {is("activating"), nil, 0, false, settle, slow},
	} {
		t.Run(name, func(t *testing.T) {
			u := &unit{state: c.state}
			url := ""
			if c.probe != nil {
				web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					u.mu.Lock()
					defer u.mu.Unlock()
					if !c.probe(time.Since(u.since)) {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				}))
				defer web.Close()
				url = web.URL
			}
			e := New(u, u, Policy{Gate: authority.New("serve", authority.Enforce), VerifyWait: settle})
			start := time.Now()
			err := e.RestartAndVerify(context.Background(), "x.service", "", url, c.limit, false)
			if took := time.Since(start); (err == nil) != c.ok || took < c.min || took > c.max {
				t.Errorf("%v after %s (from %s to %s)", err, took, c.min, c.max)
			}
			if errors.Is(err, ErrNotKnown) {
				t.Error("the state was known")
			}
		})
	}

	// A look without a state is no answer. If nothing else comes, the restart has neither helped nor failed.
	bad := errors.New("no bus")
	u := &unit{state: func(age time.Duration) (string, error) {
		if age < slow {
			return sensor.Unknown, bad
		}
		return "active", nil
	}}
	e := New(u, u, Policy{Gate: authority.New("serve", authority.Enforce), VerifyWait: settle})
	if err := e.RestartAndVerify(context.Background(), "x.service", "", "", limit, false); err != nil || u.looks < 2 {
		t.Errorf("%v after %d looks", err, u.looks)
	}
	u.state = func(time.Duration) (string, error) { return sensor.Unknown, bad }
	if err := e.RestartAndVerify(context.Background(), "x.service", "", "", limit, false); !errors.Is(err, ErrNotKnown) {
		t.Errorf("got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), slow)
	defer cancel()
	start := time.Now()
	if err := e.RestartAndVerify(ctx, "x.service", "", "", 20*limit, false); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*limit {
		t.Errorf("went on after the end: %v", err)
	}
}
