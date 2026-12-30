package brain

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
)

func buildRhizod(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "rhizod")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/rhizod").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return bin
}

// "rhizod session" as a process, through the proxy, with a local model and with one that needs a key.
func TestOwnHarness(t *testing.T) {
	bin, dir := buildRhizod(t), t.TempDir()
	up, calls := fakeModel(t)
	t.Setenv("OPENROUTER_API_KEY", providerKey)
	for name, local := range map[string]string{"local": up.URL, "cloud": ""} {
		before := len(calls())
		r := New(Config{Budget: budget.Open(filepath.Join(dir, name+".json")), Gate: authority.New("serve", authority.Enforce), Enabled: true, Harness: "rhizod", PiBin: "/none", RhizodBin: bin,
			AgentHome: filepath.Join(dir, name), LocalBaseURL: local, FallbackBaseURL: up.URL, FallbackModel: "vendor/x", TimeoutSec: 25}, nil)
		res, err := r.Investigate(context.Background(), Incident{IncidentID: "i", Host: "node1", Unit: "u", Detail: "password=s3cr3t99"})
		if err != nil || res.Verdict != "NO ACTION" || len(res.Stages) != 1 || res.Stages[0].TokensIn != 7 || res.CostUSD != 0.5 {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
		c, want := calls()[before:], ""
		if local == "" {
			want = "Bearer " + providerKey
		}
		if len(c) != 1 || c[0].auth != want || strings.Contains(c[0].body, "s3cr3t99") || strings.Contains(c[0].body, `"edit"`) {
			t.Errorf("%s: %d calls, first %+.300v", name, len(c), c)
		}
	}
}

// The change comes back from the copy, the model hears masked secrets only, and a session that hangs is ended.
func TestOwnHarnessChangesAndEnds(t *testing.T) {
	bin, dir := buildRhizod(t), t.TempDir()
	hang := false
	var seen strings.Builder
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"data":[{"id":"m"}]}`)
			return
		}
		_, _ = io.Copy(&seen, r.Body)
		if hang {
			<-r.Context().Done()
			return
		}
		answers := []string{
			`{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"read","arguments":"{\"path\":\"files/etc/x.conf\"}"}}]}}]}`,
			`{"choices":[{"message":{"tool_calls":[{"id":"2","function":{"name":"edit","arguments":"{\"path\":\"files/etc/x.conf\",\"oldText\":\"on=0\",\"newText\":\"on=1\"}"}}]}}]}`,
			`{"choices":[{"message":{"content":"CHANGE\nit was off"}}]}`}
		_, _ = io.WriteString(w, answers[n])
		n++
	}))
	defer srv.Close()
	cfg := Config{Budget: budget.Open(filepath.Join(dir, "b.json")), Gate: authority.New("serve", authority.Enforce), Enabled: true, Harness: "rhizod", RhizodBin: bin,
		AgentHome: filepath.Join(dir, "home"), LocalBaseURL: srv.URL, TimeoutSec: 20}
	inc := Incident{IncidentID: "i", Host: "node1", Unit: "u", Files: []File{{"/etc/x.conf", "DB_PASSWORD=s3cr3t99\non=0\n"}}}
	res, err := New(cfg, nil).Investigate(context.Background(), inc)
	if err != nil || res.Verdict != "CHANGE" || res.Changes["/etc/x.conf"] != "DB_PASSWORD=s3cr3t99\non=1\n" || res.Stages[0].ToolCalls != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if strings.Contains(seen.String(), "s3cr3t99") || !strings.Contains(seen.String(), "REDACTED") {
		t.Errorf("the model got %s", seen.String())
	}
	hang, inc.Unit, cfg.TimeoutSec = true, "u2", 1
	start := time.Now()
	res, err = New(cfg, nil).Investigate(context.Background(), inc)
	if err != nil || res.Stages[0].ExitCode == 0 || time.Since(start) > 8*time.Second {
		t.Errorf("after %s: %+v %v", time.Since(start), res, err)
	}
	cfg.Harness, inc.Unit = "other", "u3"
	if res, _ := New(cfg, nil).Investigate(context.Background(), inc); res.Verdict != "ERROR" {
		t.Errorf("%+v", res)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "home/work")); len(left) != 0 {
		t.Errorf("copies left: %v", left)
	}
}

func TestSessionNeedsARequest(t *testing.T) {
	if err := Session(context.Background(), strings.NewReader("x"), io.Discard); err == nil {
		t.Error("no error")
	}
}

func TestExtractVerdict(t *testing.T) {
	for text, want := range map[string]string{
		"CHANGE\nx": "CHANGE", "**RESTART**": "RESTART", "Verdict: CHANGE\n\nx": "CHANGE", "**VERDICT: NEEDS HUMAN**": "NEEDS HUMAN", "Done.\nVerdict: **NO ACTION**": "NO ACTION",
		"I would CHANGE it": "", "The verdict is RESTART": "", "Verdict: change": "", "Verdict: I cannot RESTART": "", "": "",
	} {
		if got := extractVerdict(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
