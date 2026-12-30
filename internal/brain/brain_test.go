package brain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/opik"
)

func writeFakePi(t *testing.T, dir, script string) string {
	t.Helper()
	p := filepath.Join(dir, "fake-pi")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInvestigateLocalThenFallbackAndOpik(t *testing.T) {
	dir := t.TempDir()

	// Mock local /v1/models server.
	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"local-model"}]}`))
	}))
	defer modelsSrv.Close()

	// Mock Opik server.
	var mu sync.Mutex
	var spans []map[string]any
	opikSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		spans = append(spans, p)
		mu.Unlock()
		w.WriteHeader(201)
	}))
	defer opikSrv.Close()

	oc, err := opik.New(opik.Config{URL: opikSrv.URL, Project: "rhizod-mesh"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Local RESTART ends without calling OpenRouter.
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	fakeFixed := writeFakePi(t, dir, `echo '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"RESTART\nRemoved bad flag"}],"usage":{"input":100,"output":20,"cost":{"total":0}}}}'`)
	r := New(Config{
		Budget:           budget.Open(filepath.Join(dir, "budget-1.json")),
		Gate:             authority.New("serve", authority.Enforce),
		Enabled:          true,
		PiBin:            fakeFixed,
		AgentHome:        filepath.Join(dir, "home1"),
		LocalBaseURL:     modelsSrv.URL,
		LocalModel:       "auto",
		FallbackProvider: "openrouter",
		FallbackModel:    "vendor/model",
		CooldownSec:      1,
	}, oc)
	incID := opik.NewUUIDv7()
	res, err := r.Investigate(context.Background(), Incident{IncidentID: incID, Host: "node1", Unit: "demo-db.service", Detail: "exit 1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "RESTART" || len(res.Stages) != 1 || res.Stages[0].Provider != "local" {
		t.Fatalf("expected 1 local RESTART stage, got %+v", res)
	}

	// 2. Local ESCALATE hands off to the fallback provider.
	fakeHandoff := writeFakePi(t, dir, `
if echo "$*" | grep -q -- "--provider local "; then
  echo '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"ESCALATE\nUnsure about conf"}],"usage":{"input":50,"output":10,"cost":{"total":0}}}}'
else
  echo '{"type":"tool_execution_end","toolName":"bash","isError":false,"result":"ok"}'
  echo '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"RESTART\nFixed by the other model"}],"usage":{"input":200,"output":40,"cost":{"total":0.001}}}}'
fi`)
	r2 := New(Config{
		Budget:           budget.Open(filepath.Join(dir, "budget-2.json")),
		Gate:             authority.New("serve", authority.Enforce),
		Enabled:          true,
		PiBin:            fakeHandoff,
		AgentHome:        filepath.Join(dir, "home2"),
		LocalBaseURL:     modelsSrv.URL,
		LocalModel:       "auto",
		FallbackProvider: "openrouter",
		FallbackModel:    "vendor/model",
		CooldownSec:      1,
	}, oc)
	res2, err := r2.Investigate(context.Background(), Incident{IncidentID: incID, Host: "node1", Unit: "demo-db.service", Detail: "exit 1"})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Verdict != "RESTART" || len(res2.Stages) != 2 || res2.Stages[1].Provider != "openrouter" {
		t.Fatalf("expected local->openrouter handoff, got %+v", res2)
	}

	// 3. Local unreachable skips straight to OpenRouter.
	r3 := New(Config{
		Budget:           budget.Open(filepath.Join(dir, "budget-3.json")),
		Gate:             authority.New("serve", authority.Enforce),
		Enabled:          true,
		PiBin:            fakeHandoff,
		AgentHome:        filepath.Join(dir, "home3"),
		LocalBaseURL:     "http://127.0.0.1:9/v1",
		LocalModel:       "auto",
		FallbackProvider: "openrouter",
		FallbackModel:    "vendor/model",
		CooldownSec:      1,
	}, oc)
	res3, err := r3.Investigate(context.Background(), Incident{IncidentID: incID, Host: "node1", Unit: "demo-db.service", Detail: "exit 1"})
	if err != nil {
		t.Fatal(err)
	}
	if res3.Verdict != "RESTART" || len(res3.Stages) != 1 || res3.Stages[0].Provider != "openrouter" {
		t.Fatalf("expected skip straight to openrouter, got %+v", res3)
	}

	// Confirm Opik received spans with matching UUIDv7 trace_id.
	mu.Lock()
	defer mu.Unlock()
	if len(spans) < 4 {
		t.Fatalf("expected >=4 spans sent to Opik, got %d", len(spans))
	}
	for _, s := range spans {
		if s["trace_id"] != incID {
			t.Fatalf("span trace_id mismatch: got %v want %s", s["trace_id"], incID)
		}
	}

	// models.json has only the model of the last stage, at the proxy, and never the key.
	mj, err := os.ReadFile(filepath.Join(dir, "home2", ".pi", "agent", "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mj), "local-model") || !strings.Contains(string(mj), "vendor/model") ||
		!strings.Contains(string(mj), "http://127.0.0.1:") || strings.Contains(string(mj), "test-key") {
		t.Fatalf("models.json missing expected models: %s", string(mj))
	}
}

func TestPassiveWorker(t *testing.T) {
	for _, mode := range []authority.Mode{authority.Disabled, authority.Observe, authority.Shadow} {
		dir := t.TempDir()
		pi := writeFakePi(t, dir, "touch "+filepath.Join(dir, "ran"))
		r := New(Config{
			Budget: budget.Open(filepath.Join(dir, "budget-4.json")),
			Gate:   authority.New("serve", mode), Enabled: true, PiBin: pi, AgentHome: dir}, nil)
		if _, err := r.Investigate(context.Background(), Incident{Unit: "fixture"}); err == nil {
			t.Fatal("worker allowed")
		}
		r.runStage(context.Background(), Incident{Unit: "fixture"}, "test", "fake", "", false)
		if _, err := os.Stat(filepath.Join(dir, "ran")); !os.IsNotExist(err) {
			t.Fatal("worker executed")
		}
	}
}

// The daily limit holds for the host, the cooldown for the unit, and both across a restart of rhizod.
func TestSessionLimits(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "budget.json")
	pi := writeFakePi(t, dir, "echo x >> "+dir+"/ran")
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	run := func(unit string, cooldown int) string {
		r := New(Config{Gate: authority.New("serve", authority.Enforce), Budget: budget.Open(file), PiBin: pi, AgentHome: dir, FallbackModel: "m", CooldownSec: cooldown, MaxPerDay: 3}, nil)
		res, _ := r.Investigate(context.Background(), Incident{Unit: unit})
		return res.Verdict + " " + res.Summary
	}
	run("a", 3600)
	if got := run("a", 3600); !strings.Contains(got, "SKIPPED repair/a: cooldown") {
		t.Error(got)
	}
	run("b", 3600)
	run("c", 3600)
	if got := run("d", 3600); !strings.Contains(got, "SKIPPED repair: limit (3 ") {
		t.Error(got)
	}
	if ran, _ := os.ReadFile(dir + "/ran"); strings.Count(string(ran), "x") != 3 {
		t.Errorf("sessions: %q", ran)
	}
	r := New(Config{Gate: authority.New("serve", authority.Enforce), PiBin: pi}, nil)
	if res, err := r.Investigate(context.Background(), Incident{Unit: "z"}); !errors.Is(err, budget.ErrUncounted) || res.Verdict != "" {
		t.Error("session without a budget", res, err)
	}
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = New(Config{Gate: authority.New("serve", authority.Enforce), Budget: budget.Open(file), PiBin: pi, AgentHome: dir, FallbackModel: "m"}, nil)
	if res, err := r.Investigate(context.Background(), Incident{Unit: "z"}); !errors.Is(err, budget.ErrUncounted) || res.Verdict != "" {
		t.Error("a damaged budget is not an error", res, err)
	}
	if ran, _ := os.ReadFile(dir + "/ran"); strings.Count(string(ran), "x") != 3 {
		t.Errorf("sessions: %q", ran)
	}
}

func TestWorkerEnvIsolationAndRedaction(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VAULT_SUPER_SECRET", "do-not-inherit-me")
	t.Setenv("RHIZOD_PRIVATE_SEED", "seed-material-1234")
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-parentkeyabcdef123456")

	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"local-model"}]}`))
	}))
	defer modelsSrv.Close()

	var mu sync.Mutex
	var rawBodies []string
	opikSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf strings.Builder
		_ = json.NewEncoder(&buf).Encode(func() any {
			var p any
			_ = json.NewDecoder(r.Body).Decode(&p)
			return p
		}())
		mu.Lock()
		rawBodies = append(rawBodies, buf.String())
		mu.Unlock()
		w.WriteHeader(201)
	}))
	defer opikSrv.Close()
	oc, err := opik.New(opik.Config{URL: opikSrv.URL, Project: "rhizod-mesh"})
	if err != nil {
		t.Fatal(err)
	}

	envDump := filepath.Join(dir, "env.txt")
	argDump := filepath.Join(dir, "args.txt")
	pi := writeFakePi(t, dir, `
env > `+envDump+`
printf '%s' "$*" > `+argDump+`
echo '{"type":"tool_execution_end","toolName":"bash","isError":false,"result":"found password=leakedToolSecret99"}'
echo '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"RESTART\ncleaned token sk-or-v1-outputleak9876543210"}],"usage":{"input":10,"output":5,"cost":{"total":0}}}}'
`)

	r := New(Config{
		Budget:        budget.Open(filepath.Join(dir, "budget.json")),
		Gate:          authority.New("serve", authority.Enforce),
		Enabled:       true,
		PiBin:         pi,
		AgentHome:     filepath.Join(dir, "home"),
		LocalBaseURL:  modelsSrv.URL,
		CooldownSec:   1,
		RedactMarkers: []string{"CANARY_DO_NOT_EGRESS"},
	}, oc)

	incID := opik.NewUUIDv7()
	res, err := r.Investigate(context.Background(), Incident{
		IncidentID: incID,
		Host:       "node1",
		Unit:       "demo-db.service",
		Detail:     "connect https://dbuser:dbPassSecret!@127.0.0.1:5432 failed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Summary, "outputleak9876543210") || !strings.Contains(res.Summary, "[REDACTED:API_KEY]") {
		t.Fatalf("expected scrubbed summary, got %q", res.Summary)
	}

	// Verify Pi child environment did not inherit parent secrets or OPENROUTER_API_KEY during local stage.
	envBytes, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"VAULT_SUPER_SECRET", "do-not-inherit-me", "RHIZOD_PRIVATE_SEED", "OPENROUTER_API_KEY", "parentkeyabcdef123456"} {
		if strings.Contains(string(envBytes), secret) {
			t.Fatalf("worker inherited forbidden env %q:\n%s", secret, string(envBytes))
		}
	}

	// Verify prompt passed to Pi had URL password scrubbed.
	argBytes, err := os.ReadFile(argDump)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argBytes), "dbPassSecret") || !strings.Contains(string(argBytes), "[REDACTED:URL_SECRET]") {
		t.Fatalf("prompt leaked URL password: %s", string(argBytes))
	}

	// Verify Opik spans contain no raw secrets.
	mu.Lock()
	joinedSpans := strings.Join(rawBodies, "\n")
	mu.Unlock()
	for _, secret := range []string{"dbPassSecret", "leakedToolSecret99", "outputleak9876543210"} {
		if strings.Contains(joinedSpans, secret) {
			t.Fatalf("Opik spans leaked %q:\n%s", secret, joinedSpans)
		}
	}

	// Canary marker in incident detail aborts before spawning Pi or spending budget.
	ranMarker := filepath.Join(dir, "canary-ran")
	piCanary := writeFakePi(t, dir, "touch "+ranMarker)
	rCanary := New(Config{
		Budget:        budget.Open(filepath.Join(dir, "budget-canary.json")),
		Gate:          authority.New("serve", authority.Enforce),
		Enabled:       true,
		PiBin:         piCanary,
		AgentHome:     filepath.Join(dir, "home-canary"),
		LocalBaseURL:  modelsSrv.URL,
		RedactMarkers: []string{"CANARY_DO_NOT_EGRESS"},
	}, oc)
	if _, err := rCanary.Investigate(context.Background(), Incident{
		IncidentID: incID,
		Host:       "node1",
		Unit:       "demo-db.service",
		Detail:     "panic with CANARY_DO_NOT_EGRESS in log",
	}); err == nil {
		t.Fatal("expected canary marker to block Investigate")
	}
	if _, err := os.Stat(ranMarker); !os.IsNotExist(err) {
		t.Fatal("Pi ran despite canary block")
	}
}
