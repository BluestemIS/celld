package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

type updating struct {
	*fakeActuator
	n    atomic.Int32
	fail error
	wait time.Duration
}

func (u *updating) Update(context.Context) error { u.n.Add(1); time.Sleep(u.wait); return u.fail }

func TestUpdatePackages(t *testing.T) {
	always := &UpdatePolicy{WindowStart: "00:00", WindowEnd: "23:54"}
	now := time.Now()
	closed := &UpdatePolicy{WindowStart: "00:00", WindowEnd: "00:01"}
	if now.Hour() == 0 {
		closed = &UpdatePolicy{WindowStart: "12:00", WindowEnd: "12:01"}
	}
	if now.Hour() == 23 && now.Minute() == 59 {
		t.Skip("the window of this test ends")
	}
	ask := func(h *harness, change func(*Request)) Response {
		r := Request{ActionID: protocol.NewIncidentID(), IncidentID: protocol.NewIncidentID(), Operation: OpUpdatePackages, ResourceID: "host:node1/packages:all"}
		if change != nil {
			change(&r)
		}
		got, err := h.client.Call(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	setup := func(mode authority.Mode, p *UpdatePolicy) (*harness, *updating) {
		h := startHarness(t, mode, []uint32{uint32(os.Getuid())})
		u := &updating{fakeActuator: h.act}
		h.srv.deps.Actuator, h.srv.cfg.SelfUpdate = u, p
		return h, u
	}
	for _, c := range []struct {
		name, reason string
		mode         authority.Mode
		policy       *UpdatePolicy
		change       func(*Request)
	}{
		{"observing", "mode", authority.Observe, always, nil},
		{"not configured", "allowlist", authority.Enforce, nil, nil},
		{"outside of the window", "window", authority.Enforce, closed, nil},
		{"another host", "resource", authority.Enforce, always, func(r *Request) { r.ResourceID = "host:node2/packages:all" }},
		{"names a unit", "params", authority.Enforce, always, func(r *Request) { r.Params.Unit = "evil.service" }},
	} {
		h, u := setup(c.mode, c.policy)
		if r := ask(h, c.change); r.Status != "denied" || r.Reason != c.reason || u.n.Load() != 0 {
			t.Errorf("%s: %+v, %d updates", c.name, r, u.n.Load())
		}
	}
	h, u := setup(authority.Enforce, always)
	h.pause.paused = true
	if r := ask(h, nil); r.Reason != DeniedPaused || u.n.Load() != 0 {
		t.Errorf("paused: %+v", r)
	}
	h.pause.mu.Lock()
	h.pause.paused = false
	h.pause.mu.Unlock()
	u.wait = 600 * time.Millisecond // longer than the lease of the test
	if r := ask(h, nil); r.Status != "ok" || u.n.Load() != 1 {
		t.Errorf("%+v", r)
	}
	u.fail = errors.New("exit 1")
	if r := ask(h, nil); r.Status != "failed" || !strings.Contains(r.Detail, "exit 1") {
		t.Errorf("%+v", r)
	}
	if r := ask(h, nil); r.Reason != DeniedBudget || u.n.Load() != 2 {
		t.Errorf("the third in a day: %+v", r)
	}
	// The node cannot get at the unit by another way.
	r := ask(h, func(r *Request) {
		r.Operation, r.ResourceID, r.Params.Unit = OpRestartUnit, "host:node1/unit:"+UpdateUnit, UpdateUnit
	})
	if r.Reason != "protected_unit" {
		t.Errorf("%+v", r)
	}
	if _, err := NewServer(Config{Host: "node1", AllowedUIDs: []uint32{1}, SelfUpdate: &UpdatePolicy{WindowStart: "5", WindowEnd: "6"}}, Deps{}); err == nil {
		t.Error("a bad window was accepted")
	}
}
