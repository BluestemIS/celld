package fleet

import (
	"strings"
	"testing"
	"time"
)

func TestBreakerGroupAndFleetTrips(t *testing.T) {
	b := NewBreaker(BreakerConfig{
		Window:        10 * time.Minute,
		Cooldown:      5 * time.Minute,
		GroupMaxHosts: 2,
		FleetMaxHosts: 3,
	})
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	// Same host repeating does not trip.
	if _, tripped := b.Record("relapsed", "db.service", "h1", "db", t0); tripped {
		t.Fatal("first event must not trip")
	}
	if _, tripped := b.Record("relapsed", "db.service", "h1", "db", t0.Add(time.Minute)); tripped {
		t.Fatal("duplicate host must not trip group breaker")
	}
	// Second distinct host in same group trips.
	trip, tripped := b.Record("relapsed", "db.service", "h2", "db", t0.Add(2*time.Minute))
	if !tripped || trip.Scope != "group:db" || len(trip.Hosts) != 2 {
		t.Fatalf("expected group trip, got tripped=%v trip=%+v", tripped, trip)
	}
	if _, open := b.IsOpen("relapsed", "db.service", t0.Add(3*time.Minute)); !open {
		t.Fatal("expected breaker to be open")
	}
	if m := b.Metrics("serve", t0.Add(3*time.Minute)); !strings.Contains(m, `rhizod_fleet_breaker_open{role="serve",scope="group:db",action="relapsed",unit="db.service"} 1`) {
		t.Fatalf("unexpected metrics: %s", m)
	}
	// Cooldown expires cleanly.
	if _, open := b.IsOpen("relapsed", "db.service", t0.Add(8*time.Minute)); open {
		t.Fatal("expected breaker to close after cooldown")
	}

	// Fleet trip across ungrouped hosts.
	if _, tripped := b.Record("change", "web.service", "a", "", t0); tripped {
		t.Fatal("host a should not trip")
	}
	if _, tripped := b.Record("change", "web.service", "b", "", t0.Add(time.Minute)); tripped {
		t.Fatal("host b should not trip")
	}
	trip, tripped = b.Record("change", "web.service", "c", "", t0.Add(2*time.Minute))
	if !tripped || trip.Scope != "fleet" || len(trip.Hosts) != 3 {
		t.Fatalf("expected fleet trip, got tripped=%v trip=%+v", tripped, trip)
	}
	b.Reset("change", "web.service")
	if _, open := b.IsOpen("change", "web.service", t0.Add(2*time.Minute)); open {
		t.Fatal("expected Reset to close breaker")
	}
}
