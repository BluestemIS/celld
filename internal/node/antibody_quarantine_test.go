package node

import (
	"testing"

	"github.com/BluestemIS/rhizod/internal/memory"
)

// TestAntibodyQuarantine verifies that memory.Classify and memory.AdmitVerified
// quarantine revoked, deprecated, draft, host-mismatched, and future-schema records,
// isolate failed/relapsed attempts into anti-memory, and remain compatible with legacy records.
func TestAntibodyQuarantine(t *testing.T) {
	cases := []struct {
		name         string
		ab           memory.Antibody
		host         string
		wantDisp     memory.Disposition
		wantReason   string
		wantVerified bool
	}{
		{"valid verified", memory.Antibody{ID: "ab-1", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "verified"}, "node1", memory.DispositionRemedy, "", true},
		{"legacy cured", memory.Antibody{ID: "ab-legacy", SchemaVersion: 0, Outcome: "cured", Status: ""}, "node1", memory.DispositionRemedy, "", false},
		{"provisional cured", memory.Antibody{ID: "ab-prov", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "provisional"}, "node1", memory.DispositionRemedy, "", false},
		{"incompatible future schema", memory.Antibody{ID: "ab-3", SchemaVersion: memory.CurrentSchemaVersion + 1, Outcome: "cured", Status: "verified"}, "node1", memory.DispositionQuarantined, "incompatible_schema", false},
		{"revoked", memory.Antibody{ID: "ab-4", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "verified", Revoked: true}, "node1", memory.DispositionQuarantined, "revoked", false},
		{"deprecated", memory.Antibody{ID: "ab-dep", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "deprecated"}, "node1", memory.DispositionQuarantined, "status_deprecated", false},
		{"draft", memory.Antibody{ID: "ab-draft", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "draft"}, "node1", memory.DispositionQuarantined, "status_draft", false},
		{"relapsed", memory.Antibody{ID: "ab-5", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "cured", Status: "relapsed"}, "node1", memory.DispositionAntiMemory, "relapsed", false},
		{"failed attempt", memory.Antibody{ID: "ab-6", SchemaVersion: memory.CurrentSchemaVersion, Outcome: "failed_attempt"}, "node1", memory.DispositionAntiMemory, "failed_attempt", false},
		{"host mismatch", memory.Antibody{ID: "ab-7", SchemaVersion: memory.CurrentSchemaVersion, Source: memory.SourceCurated, Hosts: []string{"node2"}, Outcome: "cured", Status: "verified"}, "node1", memory.DispositionQuarantined, "host_scope_mismatch", false},
	}
	for _, tc := range cases {
		disp, reason := memory.Classify(tc.ab, tc.host)
		if disp != tc.wantDisp || reason != tc.wantReason {
			t.Errorf("%s: Classify got (%v, %q), want (%v, %q)", tc.name, disp, reason, tc.wantDisp, tc.wantReason)
		}
		ok, _ := memory.AdmitVerified(tc.ab, tc.host)
		if ok != tc.wantVerified {
			t.Errorf("%s: AdmitVerified got %v, want %v", tc.name, ok, tc.wantVerified)
		}
	}
}
