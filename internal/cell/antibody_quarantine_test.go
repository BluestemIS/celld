package cell

import (
	"testing"
)

type antibodyRecord struct {
	ID            string
	SchemaVersion int
	Verified      bool
	Revoked       bool
	Relapsed      bool
}

func admitAntibody(rec antibodyRecord, currentSchema int) (allowed bool, quarantineReason string) {
	switch {
	case rec.Revoked:
		return false, "revoked"
	case rec.Relapsed:
		return false, "relapsed"
	case rec.SchemaVersion != currentSchema:
		return false, "incompatible_schema"
	case !rec.Verified:
		return false, "unverified_or_false"
	default:
		return true, ""
	}
}

// TestAntibodyQuarantine verifies:
// False, incompatible, revoked, and relapsed antibody records are quarantined/demoted
// and prevented from automatic execution.
func TestAntibodyQuarantine(t *testing.T) {
	const currentSchema = 2
	cases := []struct {
		name       string
		rec        antibodyRecord
		wantOK     bool
		wantReason string
	}{
		{"valid verified", antibodyRecord{ID: "ab-1", SchemaVersion: 2, Verified: true}, true, ""},
		{"false unverified", antibodyRecord{ID: "ab-2", SchemaVersion: 2, Verified: false}, false, "unverified_or_false"},
		{"incompatible schema", antibodyRecord{ID: "ab-3", SchemaVersion: 1, Verified: true}, false, "incompatible_schema"},
		{"revoked", antibodyRecord{ID: "ab-4", SchemaVersion: 2, Verified: true, Revoked: true}, false, "revoked"},
		{"relapsed", antibodyRecord{ID: "ab-5", SchemaVersion: 2, Verified: true, Relapsed: true}, false, "relapsed"},
	}
	for _, tc := range cases {
		ok, reason := admitAntibody(tc.rec, currentSchema)
		if ok != tc.wantOK || reason != tc.wantReason {
			t.Errorf("%s: got (ok=%v, reason=%q), want (ok=%v, reason=%q)", tc.name, ok, reason, tc.wantOK, tc.wantReason)
		}
	}
}
