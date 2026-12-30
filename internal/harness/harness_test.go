package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	well = `{"choices":[{"message":{"role":"assistant","content":"CHANGE\nflag"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"cost":0.25}}`
)

func say(text string) string {
	b, _ := json.Marshal(text)
	return `{"choices":[{"message":{"role":"assistant","content":` + string(b) + `},"finish_reason":"stop"}]}`
}

func callOf(name, args string) string { // arguments as a string, as the API has it
	b, _ := json.Marshal(args)
	return `{"choices":[{"message":{"role":"assistant","content":null,"reasoning_details":[{"k":"keep"}],"tool_calls":[{"id":"a1","type":"function","function":{"name":"` + name + `","arguments":` + string(b) + `}}]},"finish_reason":"tool_calls"}]}`
}

var verdict = regexp.MustCompile(`^(RESTART|CHANGE|NO ACTION)`)

// play runs a session against a model that gives these answers, one after the other. An answer "429 text" is an error.
func play(t *testing.T, edit bool, answers ...string) (dir string, requests []map[string]any, events string, err error) {
	t.Helper()
	dir = t.TempDir()
	for f, text := range map[string]string{"evidence/journal.txt": "start\ngiving up\n", "files/etc/db.conf": "A=1\nBROKEN=1\n", "outside": "x"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700)
		if err := os.WriteFile(filepath.Join(dir, f), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("request to %s with %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n := len(requests)
		requests = append(requests, body)
		if n >= len(answers) {
			t.Errorf("request %d was not expected", n+1)
			w.WriteHeader(400)
			return
		}
		a := answers[n]
		if code := 0; len(a) > 4 && a[3] == ' ' {
			if _, err := fmt.Sscanf(a, "%d ", &code); err == nil {
				w.WriteHeader(code)
				a = a[4:]
			}
		}
		_, _ = io.WriteString(w, a)
	}))
	defer srv.Close()
	var out bytes.Buffer
	s := &session{Request: Request{BaseURL: srv.URL + "/v1", Token: "tok", Model: "m", Prompt: "p", Dir: dir, Edit: edit, Verdict: verdict.FindString},
		out: json.NewEncoder(&out), client: &http.Client{}, wait: time.Millisecond, left: 1 << 16}
	err = s.run(context.Background())
	return dir, requests, out.String(), err
}

func lastMessage(r map[string]any) map[string]any {
	m := r["messages"].([]any)
	return m[len(m)-1].(map[string]any)
}

func conf(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "files/etc/db.conf"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRepair(t *testing.T) {
	args := `{"path":"files/etc/db.conf","oldText":"BROKEN=1","newText":"BROKEN=0"}`
	quoted, _ := json.Marshal(args)
	for name, change := range map[string]string{
		"as the API has it":   callOf("edit", args),
		"list of Pi":          callOf("edit", `{"path":"./files/etc/db.conf","edits":[{"oldText":"BROKEN=1","newText":"BROKEN=0"}]}`),
		"list as text":        callOf("edit", `{"path":"files/etc/db.conf","edits":"[{\"oldText\":\"BROKEN=1\",\"newText\":\"BROKEN=0\"}]"}`),
		"arguments as object": `{"choices":[{"message":{"content":"","tool_calls":[{"function":{"name":"edit","arguments":` + args + `}}]},"finish_reason":"stop"}]}`,
		"arguments as text":   `{"choices":[{"message":{"tool_calls":[{"id":"","function":{"name":"edit","arguments":` + string(quoted) + `}}]}}]}`,
		"in the text, JSON":   say("<think>hm </think>I edit.\n<tool_call>\n{\"name\":\"edit\",\"arguments\":" + args + "}\n</tool_call>"),
		"in the text, XML":    say("<tool_call>\n<function=edit>\n<parameter=path>\nfiles/etc/db.conf\n</parameter>\n<parameter=oldText>\nBROKEN=1\n</parameter>\n<parameter=newText>\nBROKEN=0\n</parameter>\n</function>\n</tool_call>"),
	} {
		t.Run(name, func(t *testing.T) {
			dir, req, ev, err := play(t, true, callOf("read", `{"path":"evidence/journal.txt"}`), change, well)
			if err != nil || len(req) != 3 || conf(t, dir) != "A=1\nBROKEN=0\n" {
				t.Fatalf("err=%v, %d requests, file %q\n%s", err, len(req), conf(t, dir), ev)
			}
			if c, _ := lastMessage(req[1])["content"].(string); c != "start\ngiving up\n" || lastMessage(req[1])["tool_call_id"] != "a1" {
				t.Errorf("the model got %v", lastMessage(req[1]))
			}
			// Some models refuse to go on without their own extra fields.
			if b, _ := json.Marshal(req[1]["messages"]); !strings.Contains(string(b), `"reasoning_details":[{"k":"keep"}]`) {
				t.Errorf("lost: %s", b)
			}
			if !strings.Contains(ev, `"cost":{"total":0.25},"input":7,"output":3`) || strings.Count(ev, "tool_execution_end") != 2 {
				t.Error(ev)
			}
		})
	}
}

func TestToolsKeepToTheirFiles(t *testing.T) {
	for name, c := range map[string]struct {
		edit             bool
		tool, args, want string
	}{
		"no shell":          {true, "bash", `{"command":"id"}`, "tool not allowed"},
		"key":               {true, "read", `{"path":"/etc/rhizod/keys/ed25519.key"}`, "rhizod guard"},
		"way out":           {true, "read", `{"path":"files/../../../../etc/passwd"}`, "rhizod guard"},
		"evidence is fixed": {true, "edit", `{"path":"evidence/journal.txt","oldText":"start","newText":"x"}`, "only those in files/"},
		"nothing to edit":   {false, "edit", `{"path":"files/etc/db.conf","oldText":"A=1","newText":"A=2"}`, "tool not allowed"},
		"not there":         {true, "edit", `{"path":"files/etc/db.conf","oldText":"C=1","newText":"C=2"}`, "occurs 0 times"},
		"twice":             {true, "edit", `{"path":"files/etc/db.conf","oldText":"=1","newText":"=2"}`, "occurs 2 times"},
		"half of a list":    {true, "edit", `{"path":"files/etc/db.conf","edits":[{"oldText":"A=1","newText":"A=2"},{"oldText":"C","newText":"D"}]}`, "Nothing was changed"},
		"empty":             {true, "edit", `{"path":"files/etc/db.conf","oldText":"","newText":"x"}`, "must not be empty"},
		"not JSON":          {true, "read", `{"path":`, "not a JSON object"},
		"directory":         {true, "read", `{"path":"files/etc"}`, "no regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, req, ev, err := play(t, c.edit, callOf(c.tool, c.args), say("NO ACTION"))
			if got, _ := lastMessage(req[1])["content"].(string); err != nil || !strings.Contains(got, c.want) || !strings.Contains(ev, `"isError":true`) {
				t.Errorf("err=%v got %q", err, got)
			}
			if conf(t, dir) != "A=1\nBROKEN=1\n" {
				t.Error("the file has changed")
			}
		})
	}
}

func TestSymlinkIsNoWayOut(t *testing.T) {
	dir, secret := t.TempDir(), filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("key"), 0o600)
	_ = os.Mkdir(filepath.Join(dir, "files"), 0o700)
	_ = os.Symlink(secret, filepath.Join(dir, "files/link"))
	var c toolCall
	c.Function.Name, c.Function.Arguments = "read", []byte(`{"path":"files/link"}`)
	if got, err := (&session{Request: Request{Dir: dir}, left: 99}).tool(c); err == nil {
		t.Fatalf("read %q", got)
	}
}

func TestUnusableAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		answers []string
		nudge   string
	}{
		"no verdict":          {[]string{say("It is broken."), say("RESTART\nhelps")}, "start with the verdict"},
		"only thoughts":       {[]string{say("<think>RESTART?</think>"), say("RESTART")}, "start with the verdict"},
		"change without edit": {[]string{well, say("NO ACTION")}, "edited no file"},
		"cut off":             {[]string{`{"choices":[{"message":{"content":"RESTART because"},"finish_reason":"length"}]}`, say("RESTART")}, "too long"},
		"it stays that way":   {[]string{say("a"), say("b"), say("c")}, "start with the verdict"},
		"empty, then an edit": {[]string{`{"choices":[{"message":{"content":null}}]}`, callOf("edit", `{"path":"files/etc/db.conf","oldText":"A=1","newText":"A=2"}`), well}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, req, _, err := play(t, true, c.answers...)
			if err != nil || len(req) != len(c.answers) {
				t.Fatalf("err=%v after %d requests", err, len(req))
			}
			if got, _ := lastMessage(req[1])["content"].(string); !strings.Contains(got, c.nudge) {
				t.Errorf("the model was told %q", got)
			}
		})
	}
}

func TestErrorsOfTheModel(t *testing.T) {
	for name, c := range map[string]struct {
		answers []string
		ok      bool
	}{
		"busy, then well":      {[]string{`429 {"error":{"message":"slow down","code":429}}`, "502 bad gateway", say("RESTART")}, true},
		"error inside a 200":   {[]string{`{"error":{"message":"provider is down","code":502}}`, say("RESTART")}, true},
		"error of the choice":  {[]string{`{"choices":[{"message":{"content":""},"error":{"message":"overloaded","code":503}}]}`, say("RESTART")}, true},
		"no choices":           {[]string{`{"choices":[]}`, say("RESTART")}, true},
		"three times":          {[]string{"500 x", "500 x", "500 x"}, false},
		"no use to try again":  {[]string{`404 {"error":{"message":"No endpoints found that support tool use","code":404}}`}, false},
		"refused by the proxy": {[]string{`403 {"error":{"message":"rhizod: secret","code":403}}`}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, req, _, err := play(t, true, c.answers...)
			if (err == nil) != c.ok || len(req) != len(c.answers) {
				t.Errorf("err=%v after %d requests, want %d", err, len(req), len(c.answers))
			}
		})
	}
}

func TestEndlessSession(t *testing.T) {
	answers := make([]string, maxTurns)
	for i := range answers {
		answers[i] = callOf("read", `{"path":"evidence/journal.txt"}`)
	}
	_, req, _, err := play(t, true, answers...)
	if err == nil || req[maxTurns-1]["tool_choice"] != "none" || req[0]["tool_choice"] != nil {
		t.Errorf("err=%v, last request %v", err, req[maxTurns-1]["tool_choice"])
	}
}

func TestRead(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	log := b.String()
	for name, c := range map[string]struct {
		text       string
		in         map[string]any
		end        bool
		first, has string
	}{
		"beginning":     {log, nil, false, "line 1\n", "(lines 1 to "},
		"end":           {log, nil, true, "line ", "line 5000\n(lines "},
		"part":          {log, map[string]any{"offset": 10.0, "limit": 2.0}, true, "line 10\nline 11\n", "(lines 10 to 11 of 5000"},
		"end, limited":  {log, map[string]any{"limit": "2"}, true, "line 4999\nline 5000\n", "(lines 4999 to 5000 of 5000"},
		"behind it":     {log, map[string]any{"offset": 9999.0}, false, "(the file has only 5000 lines)", ""},
		"all":           {"a\nb", nil, true, "a\nb", ""},
		"empty":         {"", nil, true, "(the file is empty)", ""},
		"one long line": {strings.Repeat("ä", maxRead), nil, true, "ä", "(line 1 of 1, cut off)"},
	} {
		got := read(c.text, c.in, c.end)
		if !strings.HasPrefix(got, c.first) || !strings.Contains(got, c.has) || len(got) > maxRead+100 || strings.ContainsRune(got, '\uFFFD') {
			t.Errorf("%s: %d bytes, %.60q ... %q", name, len(got), got, got[max(0, len(got)-70):])
		}
	}
}

func TestReadingHasAnEnd(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "f"), bytes.Repeat([]byte("0123456789\n"), 100), 0o600)
	s := &session{Request: Request{Dir: dir}, left: 1500}
	var c toolCall
	c.Function.Name, c.Function.Arguments = "read", []byte(`{"path":"f"}`)
	n := 0
	for ; n < 9; n++ {
		if _, err := s.tool(c); err != nil {
			break
		}
	}
	if n != 2 {
		t.Errorf("%d reads", n)
	}
}
