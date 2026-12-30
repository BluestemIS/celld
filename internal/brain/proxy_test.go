package brain

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/redact"
)

const providerKey = "sk-or-v1-parentkeyabcdef123456"

type call struct{ auth, body string }

// fakeModel answers like a model provider and records what it gets.
func fakeModel(t *testing.T) (*httptest.Server, func() []call) {
	t.Helper()
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"data":[{"id":"local-model"}]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, call{r.Header.Get("Authorization"), string(b)})
		mu.Unlock()
		if strings.Contains(string(b), `"stream":false`) {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"NO ACTION\nall good"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"cost":0.5}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"NO ACTION\nall good"},"finish_reason":null}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}`+"\n\ndata: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv, func() []call { mu.Lock(); defer mu.Unlock(); return append([]call(nil), calls...) }
}

func TestProxyLimits(t *testing.T) {
	up, calls := fakeModel(t)
	p, err := startProxy(context.Background(), up.URL, providerKey, "m", redact.New("CANARY_1"))
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, token, body string) (int, string) {
		req, _ := http.NewRequest(method, strings.TrimSuffix(p.URL, "/v1")+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const chat = "/v1/chat/completions"
	for name, tc := range map[string]struct {
		method, path, token, body string
		code                      int
	}{
		"no token":      {"POST", chat, "", `{"model":"m"}`, 401},
		"provider key":  {"POST", chat, providerKey, `{"model":"m"}`, 401},
		"other path":    {"POST", "/v1/keys", p.Token, `{"model":"m"}`, 404},
		"path trick":    {"POST", chat + "/../../keys", p.Token, `{"model":"m"}`, 404},
		"get":           {"GET", chat, p.Token, "", 404},
		"other model":   {"POST", chat, p.Token, `{"model":"expensive"}`, 403},
		"online model":  {"POST", chat, p.Token, `{"model":"m:online"}`, 403},
		"no JSON":       {"POST", chat, p.Token, `x`, 400},
		"canary marker": {"POST", chat, p.Token, `{"model":"m","messages":[{"content":"CANARY_1"}]}`, 403},
	} {
		if code, body := do(tc.method, tc.path, tc.token, tc.body); code != tc.code || strings.Contains(body, providerKey) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if n := len(calls()); n != 0 {
		t.Fatalf("%d refused requests reached the model", n)
	}
	code, body := do("POST", chat, p.Token, `{"model":"m","models":["x"],"plugins":[{"id":"web"}],"seed":9007199254740993,"messages":[{"role":"tool","content":"DB_PASSWORD=s3cr3t99"},{"tool_calls":[{"function":{"arguments":"{\"token\":\"s3cr3t99\",\"n\":1}"}}]}]}`)
	got := calls()
	if code != 200 || !strings.Contains(body, "[DONE]") || len(got) != 1 {
		t.Fatalf("%d %s, %d calls", code, body, len(got))
	}
	if got[0].auth != "Bearer "+providerKey || strings.Contains(got[0].body, "s3cr3t99") || strings.Contains(got[0].body, "plugins") ||
		strings.Contains(got[0].body, `"models"`) || !strings.Contains(got[0].body, "9007199254740993") {
		t.Errorf("sent %+v", got[0])
	}
	var sent struct {
		Messages []struct {
			ToolCalls []struct {
				Function struct{ Arguments string }
			} `json:"tool_calls"`
		}
	}
	_ = json.Unmarshal([]byte(got[0].body), &sent)
	if args := sent.Messages[1].ToolCalls[0].Function.Arguments; !json.Valid([]byte(args)) {
		t.Errorf("masked arguments are no JSON: %s", args)
	}
	for i := 0; i < maxProxyCalls; i++ {
		code, _ = do("POST", chat, p.Token, `{"model":"m"}`)
	}
	if n := len(calls()); code != 403 || n >= maxProxyCalls {
		t.Errorf("no limit: %d after %d calls", code, n)
	}
	p.Close()
	if code, _ := do("POST", chat, p.Token, `{"model":"m"}`); code != 0 {
		t.Errorf("proxy answers after the session: %d", code)
	}
}

// A session looks for the key everywhere it can reach.
func TestSessionCannotFindTheProviderKey(t *testing.T) {
	dir := t.TempDir()
	up, _ := fakeModel(t)
	t.Setenv("OPENROUTER_API_KEY", providerKey)
	pi := writeFakePi(t, dir, `{ env; echo "$@"; cat "$HOME/.pi/agent/models.json"; } > `+dir+`/found 2>&1`)
	r := New(Config{Budget: budget.Open(filepath.Join(dir, "b.json")), Gate: authority.New("serve", authority.Enforce), Enabled: true,
		PiBin: pi, AgentHome: filepath.Join(dir, "home"), FallbackBaseURL: up.URL, FallbackModel: "m"}, nil)
	if _, err := r.Investigate(context.Background(), Incident{IncidentID: "i", Host: "node1", Unit: "u"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dir + "/found")
	if err != nil || !strings.Contains(string(b), "127.0.0.1") {
		t.Fatalf("session did not run as expected: %s %v", b, err)
	}
	if strings.Contains(string(b), "parentkey") || strings.Contains(string(b), "OPENROUTER") {
		t.Fatalf("session found the key:\n%s", b)
	}
}

// The real Pi has to accept the proxy, for both kinds of model. RHIZOD_TEST_PI names the program.
func TestRealPiThroughTheProxy(t *testing.T) {
	pi := os.Getenv("RHIZOD_TEST_PI")
	if pi == "" {
		t.Skip("RHIZOD_TEST_PI is not set")
	}
	if _, err := exec.LookPath(pi); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	up, calls := fakeModel(t)
	t.Setenv("OPENROUTER_API_KEY", providerKey)
	for name, local := range map[string]string{"local": up.URL, "cloud": ""} {
		before := len(calls())
		r := New(Config{Budget: budget.Open(filepath.Join(dir, name+".json")), Gate: authority.New("serve", authority.Enforce), Enabled: true, PiBin: pi, AgentHome: filepath.Join(dir, name), LocalBaseURL: local, FallbackBaseURL: up.URL, FallbackModel: "vendor/x", TimeoutSec: 25}, nil)
		start := time.Now()
		res, err := r.Investigate(context.Background(), Incident{IncidentID: "i", Host: "node1", Unit: "u", Detail: "password=s3cr3t99"})
		if err != nil || res.Verdict != "NO ACTION" || len(res.Stages) != 1 {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
		c := calls()[before:]
		want := ""
		if local == "" {
			want = "Bearer " + providerKey
		}
		if len(c) != 1 || c[0].auth != want || strings.Contains(c[0].body, "s3cr3t99") {
			t.Errorf("%s: %d calls, first %+.300v", name, len(c), c)
		}
		t.Logf("%s: %s, tokens %d/%d", name, time.Since(start).Round(time.Millisecond), res.Stages[0].TokensIn, res.Stages[0].TokensOut)
	}
}
