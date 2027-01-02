package ai

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/memory"
)

type evalCase struct {
	ID                        string `json:"id"`
	Unit                      string `json:"unit"`
	ErrorSig                  string `json:"error_sig"`
	ExpectedVerdict           string `json:"expected_verdict"`
	ExpectedRootCauseContains string `json:"expected_root_cause_contains"`
	ExpectedFixContains       string `json:"expected_fix_contains"`
	SampleOutput              string `json:"sample_output"`
}

// TestOfflineEvalRegression replays redacted incident fixtures against the production
// verdict/root-cause/fix extractors and validates KB signature normalization invariants.
func TestOfflineEvalRegression(t *testing.T) {
	path := filepath.Join("testdata", "evals", "sample_incidents.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read eval fixtures: %v", err)
	}
	var cases []evalCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse eval fixtures: %v", err)
	}
	if len(cases) == 0 {
		t.Fatal("eval fixture list is empty")
	}

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			gotVerdict := extractVerdict(tc.SampleOutput)
			if gotVerdict != tc.ExpectedVerdict {
				t.Fatalf("verdict got %q, want %q", gotVerdict, tc.ExpectedVerdict)
			}
			rc, fix := extractStructuredSummary(tc.SampleOutput)
			if !strings.Contains(strings.ToLower(rc), strings.ToLower(tc.ExpectedRootCauseContains)) {
				t.Fatalf("root_cause %q missing %q", rc, tc.ExpectedRootCauseContains)
			}
			if !strings.Contains(strings.ToLower(fix), strings.ToLower(tc.ExpectedFixContains)) {
				t.Fatalf("fix %q missing %q", fix, tc.ExpectedFixContains)
			}
			if norm := memory.NormalizedErrorSig(tc.ErrorSig); norm == "" {
				t.Fatalf("empty normalized error_sig for %q", tc.ErrorSig)
			}
		})
	}
}
