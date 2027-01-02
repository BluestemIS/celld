package dashboard

import (
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
)

func TestSnapshotCountsCuratedAndRevoked(t *testing.T) {
	col := NewCollector(Config{})
	now := time.Now().UTC()
	col.mu.Lock()
	col.antibodies = []memory.Antibody{
		{ID: "c1", Source: memory.SourceCurated, Status: "verified", Outcome: "cured", Timestamp: now},
		{ID: "e1", Source: memory.SourceEpisodic, Status: "verified", Outcome: "cured", Timestamp: now},
		{ID: "e2", Source: memory.SourceEpisodic, Status: "provisional", Outcome: "cured", Timestamp: now},
		{ID: "e3", Source: memory.SourceEpisodic, Status: "relapsed", Outcome: "failed_attempt", Timestamp: now},
		{ID: "r1", Source: memory.SourceEpisodic, Status: "revoked", Revoked: true, Outcome: "cured", Timestamp: now},
		{ID: "l1", Outcome: "cured", Timestamp: now},
	}
	col.mu.Unlock()

	snap := col.Snapshot()
	if snap.Counts.AntibodiesTotal != 6 {
		t.Fatalf("total=%d, want 6", snap.Counts.AntibodiesTotal)
	}
	if snap.Counts.AntibodiesCurated != 1 {
		t.Fatalf("curated=%d, want 1", snap.Counts.AntibodiesCurated)
	}
	if snap.Counts.AntibodiesVerified != 2 {
		t.Fatalf("verified=%d, want 2", snap.Counts.AntibodiesVerified)
	}
	if snap.Counts.AntibodiesRevoked != 1 {
		t.Fatalf("revoked=%d, want 1", snap.Counts.AntibodiesRevoked)
	}
	if snap.Counts.AntibodiesProvisional != 1 || snap.Counts.AntibodiesRelapsed != 1 || snap.Counts.AntibodiesLegacy != 1 {
		t.Fatalf("unexpected counts: %+v", snap.Counts)
	}
}
