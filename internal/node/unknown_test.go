package node

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/sensor"
)

// blindSys cannot read a state while broken. A slow unit answers some time after its restart.
type blindSys struct {
	*stubSys
	broken  atomic.Bool
	started atomic.Int64
}

func (s *blindSys) IsActive(ctx context.Context, unit string) (string, error) {
	if s.broken.Load() {
		return sensor.Unknown, errors.New("Failed to connect to bus")
	}
	return s.stubSys.IsActive(ctx, unit)
}

func (s *blindSys) Restart(ctx context.Context, unit string) error {
	s.started.Store(time.Now().UnixNano())
	return s.stubSys.Restart(ctx, unit)
}

func (s *blindSys) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.restarts }

func (s *blindSys) set(state string) { s.mu.Lock(); s.state = state; s.mu.Unlock() }

func blindNode(t *testing.T, state string, change func(*Config)) (*Node, *blindSys, func() string, func() protocol.Heartbeat, <-chan protocol.AuditEvent) {
	t.Helper()
	sys := &blindSys{stubSys: &stubSys{state: state}}
	old, nc, _, audits := newDurabilityTestNode(t, sys.stubSys, authority.Enforce)
	cfg := old.cfg
	cfg.Units = []UnitConfig{{Name: "app.service"}}
	cfg.MetricsFile = filepath.Join(t.TempDir(), "rhizod.prom")
	if change != nil {
		change(&cfg)
	}
	c := New(cfg, nc, sys, hands(t, cfg, sys))
	metrics := func() string { data, _ := os.ReadFile(cfg.MetricsFile); return string(data) }
	beat := func() protocol.Heartbeat {
		t.Helper()
		l, err := nc.ListHeartbeats()
		if err != nil || len(l) != 1 {
			t.Fatal(l, err)
		}
		return l[0]
	}
	return c, sys, metrics, beat, audits
}

// A state that could not be read says nothing about the unit. It is not restarted, and it is not called healthy either.
func TestUnreadStateChangesNothing(t *testing.T) {
	ctx := context.Background()
	c, sys, metrics, beat, audits := blindNode(t, "active", func(cfg *Config) { cfg.Units[0].ProbeFailures = 3 })
	const good, bad = `rhizod_unit_healthy{unit="app.service"} 1`, `rhizod_unit_healthy{unit="app.service"} 0`
	c.Tick(ctx)
	if !beat().Healthy || !strings.Contains(metrics(), good) {
		t.Fatal("not healthy at first")
	}

	c.mu.Lock()
	c.pendingDurability["app.service"] = &durabilityWatch{AntibodyID: "a", Unit: "app.service", VerifyAt: time.Now().Add(-time.Second)}
	c.activeIncidents["app.service"] = protocol.NewIncidentID()
	c.mu.Unlock()
	sys.broken.Store(true)
	for i := 1; i <= 5; i++ {
		c.Tick(ctx)
		if hb := beat(); hb.Healthy || hb.Units["app.service"] != sensor.Unknown {
			t.Errorf("look %d: %+v", i, hb)
		}
		want := good // one look is no reason for an alert
		if i >= blindLooks {
			want = bad
		}
		if !strings.Contains(metrics(), want) {
			t.Errorf("look %d: not %s", i, want)
		}
	}
	if n := sys.count(); n != 0 {
		t.Fatalf("%d restarts of a unit that runs", n)
	}
	if a := waitAudit(t, audits, "state_unknown"); !strings.Contains(a.Detail, "connect to bus") {
		t.Error(a)
	}
	select {
	case a := <-audits:
		t.Errorf("told twice, or more: %+v", a)
	case <-time.After(300 * time.Millisecond):
	}
	c.mu.Lock()
	if len(c.pendingDurability) != 1 || len(c.activeIncidents) != 1 {
		t.Error("took it for healthy or for a relapse")
	}
	c.mu.Unlock()

	// A unit that is down is an answer, and gets no patience.
	sys.broken.Store(false)
	sys.set("inactive")
	c.Tick(ctx)
	if n := sys.count(); n != 1 {
		t.Fatalf("%d restarts of a unit that is down", n)
	}
	c.Tick(ctx)
	if !beat().Healthy || !strings.Contains(metrics(), good) {
		t.Error("still counts as unknown")
	}

	// Nothing is known since the start of the node, so there is no last value to show.
	c, sys, metrics, _, _ = blindNode(t, "active", nil)
	sys.broken.Store(true)
	c.Tick(ctx)
	if strings.Contains(metrics(), "rhizod_unit_healthy{") || sys.count() != 0 {
		t.Error("made up a value, or restarted")
	}
}

// rhizod is stopped in the middle of a round. Everything that it still asks fails then.
func TestStoppedTickReportsNothing(t *testing.T) {
	for name, state := range map[string]string{"while it runs": "active", "while it is down": "failed"} {
		t.Run(name, func(t *testing.T) {
			c, sys, metrics, beat, _ := blindNode(t, "active", func(cfg *Config) {
				cfg.Units = []UnitConfig{{Name: "app.service", ProbeURL: "http://app"}, {Name: "demo-db.service", DependsOn: []string{"dep"}}}
				cfg.Dependencies = []DependencyConfig{{Name: "dep", ProbeURL: "http://dep"}}
				cfg.LookaroundSec = 1
			})
			c.SetProbeFunc(func(context.Context, string, time.Duration) (int, error) { return 200, nil })
			c.Tick(context.Background())
			before, hb := metrics(), beat()
			sys.set(state)
			ctx, cancel := context.WithCancel(context.Background())
			stop := func(ctx context.Context, url string, _ time.Duration) (int, error) {
				if url == "http://app" || state == "failed" {
					cancel()
					return 0, ctx.Err()
				}
				return 200, nil
			}
			c.SetProbeFunc(stop)
			c.Tick(ctx)
			if n := sys.count(); n != 0 {
				t.Errorf("%d restarts", n)
			}
			if now := beat(); !now.Healthy || !now.Timestamp.Equal(hb.Timestamp) {
				t.Errorf("last heartbeat: %+v", now)
			}
			if metrics() != before {
				t.Error("last metrics:", metrics())
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if len(c.activeIncidents) != 0 {
				t.Error("opened an incident")
			}
		})
	}
}

var slowTestMu sync.Mutex

// A service that answers only some seconds after its restart has been cured by it. One that needs too long has not.
func TestSlowStartIsNoFailedRestart(t *testing.T) {
	for name, c := range map[string]struct {
		limit int
		slow  time.Duration
		want  string
	}{
		"slow":     {0, 3 * time.Second, "reflex_ok"},
		"too slow": {3, time.Hour, "t2_escalation_needed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var sys atomic.Pointer[blindSys]
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if time.Since(time.Unix(0, sys.Load().started.Load())) < c.slow {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			defer web.Close()
			slowTestMu.Lock() // the helpers share the connection of the executor
			cl, s, _, _, audits := blindNode(t, "failed", func(cfg *Config) {
				cfg.VerifyWaitSec = 1
				cfg.Units[0].ProbeURL, cfg.Units[0].StartLimitSec = web.URL, c.limit
			})
			sys.Store(s)
			slowTestMu.Unlock()
			start := time.Now()
			cl.Tick(context.Background())
			took := time.Since(start)
			for {
				select {
				case a := <-audits:
					if a.Event == "action" {
						continue // the journal of the executor
					}
					if a.Event != c.want {
						t.Fatalf("got %+v, want %s", a, c.want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("no audit event")
				}
				break
			}
			if n := s.count(); n != 1 || took < 2*time.Second || took > 15*time.Second {
				t.Errorf("%d restarts, %s", n, took)
			}
		})
	}
}

func TestCheckUnits(t *testing.T) {
	for limit, ok := range map[int]bool{0: true, 1: true, maxStartLimit: true, -1: false, maxStartLimit + 1: false} {
		if err := checkUnits([]UnitConfig{{Name: "a"}, {Name: "b", StartLimitSec: limit}}); (err == nil) != ok {
			t.Errorf("%d: %v", limit, err)
		}
	}
	if d := (UnitConfig{}).startLimit(); d != startLimit*time.Second {
		t.Error(d)
	}
}
