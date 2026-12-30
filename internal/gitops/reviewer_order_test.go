package gitops

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
)

const orderDiff = "--- a/hosts/node1/db.conf\n+++ b/hosts/node1/db.conf\n@@ -1 +1 @@\n-BROKEN_FLAG=1\n+BROKEN_FLAG=0\n"

// The local model comes first and its answer is final. OpenRouter is asked only without an answer.
func TestReviewerAsksTheLocalModelFirst(t *testing.T) {
	answer := func(content string) string {
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
		return string(b)
	}
	yes, no := answer(`{"decision":"APPROVE","critique":"x"}`), answer(`{"decision":"REJECT","critique":"x"}`)
	defer func(d time.Duration) { localWait = d }(localWait)
	localWait = 300 * time.Millisecond
	const models = `{"data":[{"id":"local"}]}`
	for _, c := range []struct {
		name, models, local string // empty: HTTP 503
		off, noKey, hangs   bool
		cloud               string
		decision, model     string
		asked               int // calls of OpenRouter
	}{
		{name: "local approves", models: models, local: yes, cloud: no, decision: "APPROVE", model: "local"},
		{name: "local refuses", models: models, local: no, cloud: yes, decision: "REJECT", model: "local"},
		{name: "local gives no JSON", models: models, local: answer("fine"), cloud: yes, decision: "REJECT", model: "local"},
		{name: "local is off", off: true, cloud: yes, decision: "APPROVE", model: "cloud", asked: 1},
		{name: "local is off, cloud refuses", off: true, cloud: no, decision: "REJECT", model: "cloud", asked: 1},
		{name: "local loads its model", models: `{"data":[]}`, local: yes, cloud: no, decision: "REJECT", model: "cloud", asked: 1},
		{name: "local fails", models: models, cloud: yes, decision: "APPROVE", model: "cloud", asked: 1},
		{name: "local hangs", models: models, hangs: true, cloud: yes, decision: "APPROVE", model: "cloud", asked: 1},
		{name: "both fail", off: true, decision: "REJECT", model: "none", asked: 1},
		{name: "local is off, no key", off: true, noKey: true, cloud: yes, decision: "REJECT", model: "none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			reply := func(w http.ResponseWriter, body string) {
				if body == "" {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				_, _ = w.Write([]byte(body))
			}
			local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.Header.Get("Authorization"), "secret-key") {
					t.Error("the local model got the key")
				}
				if strings.HasSuffix(r.URL.Path, "/models") {
					reply(w, c.models)
					return
				}
				if c.hangs {
					_, _ = io.Copy(io.Discard, r.Body) // only then the server sees the client leave
					<-r.Context().Done()
					return
				}
				reply(w, c.local)
			}))
			defer local.Close()
			if c.off {
				local.Close()
			}
			asked := 0
			cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked++
				if r.Header.Get("Authorization") != "Bearer secret-key" {
					t.Error("OpenRouter did not get the key")
				}
				reply(w, c.cloud)
			}))
			defer cloud.Close()
			key := "secret-key"
			if c.noKey {
				key = ""
			}
			t.Setenv("OPENROUTER_API_KEY", key)
			r := &Reviewer{host: "hv1", gate: authority.New("reviewer", authority.Enforce), http: &http.Client{}, cloud: budget.Open(filepath.Join(t.TempDir(), "cloud")),
				cfg: ReviewConfig{MaxCloudPerDay: 20, PrimaryURL: cloud.URL, PrimaryModel: "cloud", FallbackBaseURL: local.URL + "/v1"}}
			d, why, model, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: orderDiff})
			if d != c.decision || model != c.model || asked != c.asked {
				t.Errorf("%s by %s (%s), %d calls of OpenRouter", d, model, why, asked)
			}
		})
	}
}

// With the real models: RHIZOD_TEST_LOCAL is the address of the local one, OPENROUTER_API_KEY and RHIZOD_TEST_CLOUD the other.
func TestReviewerRealModels(t *testing.T) {
	local, cloud := os.Getenv("RHIZOD_TEST_LOCAL"), os.Getenv("RHIZOD_TEST_CLOUD")
	if local == "" || cloud == "" {
		t.Skip("needs RHIZOD_TEST_LOCAL and RHIZOD_TEST_CLOUD")
	}
	bad := strings.Replace(orderDiff, "+1 @@", "+1,3 @@", 1) + "+LISTEN=0.0.0.0\n+AUTH=off\n"
	for name, url := range map[string]string{"local on": local, "local off": "http://127.0.0.1:9/v1"} {
		for diff, want := range map[string]string{orderDiff: "APPROVE", bad: "REJECT"} {
			r := &Reviewer{host: "hv1", gate: authority.New("reviewer", authority.Enforce), http: &http.Client{}, cloud: budget.Open(filepath.Join(t.TempDir(), "cloud")),
				cfg: ReviewConfig{MaxCloudPerDay: 20, PrimaryURL: "https://openrouter.ai/api/v1/chat/completions", PrimaryModel: cloud, FallbackBaseURL: url,
					Files: map[string]string{"hosts/node1/db.conf": "demo-db.service"}}}
			d, why, model, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: diff})
			t.Logf("%s: %s by %s: %s", name, d, model, why)
			if d != want || (model == cloud) != (name == "local off") {
				t.Errorf("%s: want %s", name, want)
			}
		}
	}
}
