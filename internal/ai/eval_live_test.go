//go:build eval

package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLiveEvalRegression sends redacted incident fixtures against a live OpenAI-compatible
// local LLM endpoint configured via RHIZOD_EVAL_LLM_URL (and optional RHIZOD_EVAL_MODEL).
// Run with:
//
//	RHIZOD_EVAL_LLM_URL=http://127.0.0.1:8080/v1/chat/completions go test -tags=eval -v ./internal/ai -run TestLiveEvalRegression
func TestLiveEvalRegression(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("RHIZOD_EVAL_LLM_URL"))
	if endpoint == "" {
		t.Skip("RHIZOD_EVAL_LLM_URL not set; skipping live eval")
	}
	model := strings.TrimSpace(os.Getenv("RHIZOD_EVAL_MODEL"))
	if model == "" {
		model = "local"
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "evals", "sample_incidents.json"))
	if err != nil {
		t.Fatalf("read eval fixtures: %v", err)
	}
	var cases []evalCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse eval fixtures: %v", err)
	}
	client := &http.Client{Timeout: 45 * time.Second}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			prompt := "Diagnose this systemd incident. Respond with exactly:\nVERDICT (RESTART | CHANGE | NO ACTION | NEEDS HUMAN)\nRoot cause: <one line>\nFix: <one line>\n\nUnit: " + tc.Unit + "\nError: " + tc.ErrorSig
			body, _ := json.Marshal(map[string]any{
				"model": model,
				"messages": []map[string]string{
					{"role": "user", "content": prompt},
				},
				"temperature": 0,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("llm request failed: %v", err)
			}
			defer resp.Body.Close()
			var parsed struct {
				Choices []struct {
					Message struct {
						Content string `json:"content"`
					} `json:"message"`
				} `json:"choices"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if len(parsed.Choices) == 0 {
				t.Fatal("empty llm choices")
			}
			txt := parsed.Choices[0].Message.Content
			got := extractVerdict(txt)
			rc, fix := extractStructuredSummary(txt)
			if got == "" {
				t.Fatalf("no verdict extracted from: %q", txt)
			}
			t.Logf("verdict=%s (want=%s) root_cause=%q fix=%q", got, tc.ExpectedVerdict, rc, fix)
		})
	}
}
