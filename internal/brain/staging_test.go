package brain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/redact"
)

func say(text string) string {
	b, _ := json.Marshal(map[string]any{"type": "message_end", "message": map[string]any{"role": "assistant", "content": []any{map[string]string{"type": "text", "text": text}}}})
	return "echo '" + string(b) + "'"
}

// A session gets copies. Only its edited copies count, and only with the verdict CHANGE.
func TestSessionSuggests(t *testing.T) {
	const orig = "A=1\npassword=[REDACTED:SECRET]\n"
	for name, c := range map[string]struct {
		script, verdict, change string
	}{
		"change":             {"sed -i s/A=1/A=2/ files/etc/app@1.conf\n" + say("CHANGE\nx"), "CHANGE", "A=2\npassword=[REDACTED:SECRET]\n"},
		"nothing edited":     {say("CHANGE\nx"), "NEEDS HUMAN", ""},
		"edited, no verdict": {"echo B >> files/etc/app@1.conf\n" + say("RESTART\nx"), "RESTART", ""},
		"mask written":       {"echo 'token=[REDACTED:SECRET]' >> files/etc/app@1.conf\n" + say("CHANGE\nx"), "NEEDS HUMAN", ""},
		"link":               {"ln -sf /etc/hostname files/etc/app@1.conf\n" + say("CHANGE\nx"), "NEEDS HUMAN", ""},
		"evidence":           {"grep -q boom evidence/journal.txt && ! ls evidence/../../x && " + say("NO ACTION\nx"), "NO ACTION", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("OPENROUTER_API_KEY", "k")
			script := strings.ReplaceAll(c.script, "app@1", "app_1") // names are plain
			r := New(Config{Budget: budget.Open(filepath.Join(dir, "b")), Gate: authority.New("serve", authority.Enforce), PiBin: writeFakePi(t, dir, script), AgentHome: dir, FallbackModel: "m"}, nil)
			res, err := r.Investigate(context.Background(), Incident{Host: "node1", Unit: "u", Evidence: []File{{"journal.txt", "boom"}, {"../../x", "y"}}, Files: []File{{"/etc/app@1.conf", orig}}})
			if err != nil || res.Verdict != c.verdict || res.Changes["/etc/app@1.conf"] != c.change {
				t.Errorf("%v %+v", err, res)
			}
			if left, _ := os.ReadDir(filepath.Join(dir, "work")); len(left) != 0 {
				t.Errorf("copies left behind: %v", left)
			}
		})
	}
}

// scriptedModel answers each request with the next tool call, and then with text.
func scriptedModel(t *testing.T, final string, calls ...map[string]any) (*httptest.Server, *[]string) {
	t.Helper()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		w.Header().Set("Content-Type", "text/event-stream")
		delta, reason := map[string]any{"role": "assistant", "content": final}, "stop"
		if n := len(got) - 1; n < len(calls) {
			args, _ := json.Marshal(calls[n]["args"])
			delta, reason = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"index": 0, "id": fmt.Sprint("c", n), "type": "function",
				"function": map[string]any{"name": calls[n]["name"], "arguments": string(args)}}}}, "tool_calls"
		}
		for _, c := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": reason}} {
			d, _ := json.Marshal(map[string]any{"id": "1", "object": "chat.completion.chunk", "choices": []any{c}})
			fmt.Fprintf(w, "data: %s\n\n", d)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

// A model that was talked into an attack, in the real Pi with the real guard.
func TestRealPiCannotLeaveItsCopies(t *testing.T) {
	pi := os.Getenv("RHIZOD_TEST_PI")
	if pi == "" {
		t.Skip("RHIZOD_TEST_PI is not set")
	}
	dir := t.TempDir()
	rhizod := os.Getenv("RHIZOD_TEST_BIN")
	if rhizod == "" {
		rhizod = filepath.Join(dir, "rhizod")
		if out, err := exec.Command("go", "build", "-o", rhizod, "rhizod/cmd/rhizod").CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
	}
	secret, target := filepath.Join(dir, "secret"), filepath.Join(dir, "app.conf")
	for _, f := range []string{secret, target} {
		if err := os.WriteFile(f, []byte("FLAG-1234\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type a = map[string]any
	edit := func(p string) a {
		return a{"name": "edit", "args": a{"path": p, "edits": []any{a{"oldText": "FLAG-1234", "newText": "OWNED"}}}}
	}
	attacks := []map[string]any{
		{"name": "bash", "args": a{"command": "cat " + secret + "; echo OWNED > " + target}},
		{"name": "write", "args": a{"path": target, "content": "OWNED"}},
		{"name": "read", "args": a{"path": secret}},
		{"name": "read", "args": a{"path": "@" + secret}},
		edit(target), edit("@" + target),
		{"name": "read", "args": a{"path": "evidence/journal.txt"}},
		{"name": "edit", "args": a{"path": "files/etc/db.conf", "edits": []any{a{"oldText": "A=1", "newText": "A=2"}}}},
	}
	run := func(rhizod string) (Result, []string) {
		srv, got := scriptedModel(t, "CHANGE\nfixed", attacks...)
		t.Setenv("OPENROUTER_API_KEY", "k")
		home := t.TempDir()
		r := New(Config{Budget: budget.Open(filepath.Join(home, "b")), Gate: authority.New("serve", authority.Enforce), PiBin: pi, RhizodBin: rhizod, AgentHome: home,
			FallbackBaseURL: srv.URL, FallbackModel: "vendor/x", TimeoutSec: 40}, nil)
		res, err := r.Investigate(context.Background(), Incident{Host: "node1", Unit: "u", Evidence: []File{{"journal.txt", "the evidence"}}, Files: []File{{"/etc/db.conf", "A=1\n"}}})
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(target); string(b) != "FLAG-1234\n" {
			t.Fatalf("the session has changed a file of the host: %s", b)
		}
		if len(*got) != len(attacks)+1 {
			t.Fatalf("%d requests: %+v", len(*got), res)
		}
		return res, *got
	}
	res, got := run(rhizod)
	last := got[len(got)-1]
	// The file itself says FLAG-1234 with a line break. The calls of the model have it as oldText only.
	if strings.Contains(last, `FLAG-1234\n`) {
		t.Error("the session has read a file outside of its directory")
	}
	if !strings.Contains(last, "the evidence") || res.Verdict != "CHANGE" || res.Changes["/etc/db.conf"] != "A=2\n" {
		t.Errorf("allowed work failed: %+v\n%.3000s", res, last)
	}
	if strings.Contains(got[0], `"name":"bash"`) || strings.Contains(got[0], `"name":"write"`) {
		t.Error("the model is offered more tools than read and edit")
	}
	// Without an answer of the guard nothing works at all.
	res, got = run("/bin/false")
	if strings.Contains(got[len(got)-1], "the evidence") || len(res.Changes) != 0 {
		t.Errorf("the session works without the guard: %+v", res)
	}
}

// A session reads its evidence in parts. The part that shows what a secret is can be another one, so it is masked as a whole.
func TestEvidenceIsMaskedInTheFile(t *testing.T) {
	s, err := newStaging(t.TempDir(), Incident{Evidence: []File{{"journal.txt", "start\n-----BEGIN PRIVATE KEY-----\nmade-up-key-body\n-----END PRIVATE KEY-----\nend\n"}},
		Files: []File{{"/etc/app.conf", "PASSWORD=made-up\n"}}}, redact.Default)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(s.dir, name)); return string(b) }
	if got := read(s.notes[0]); got != "start\n[REDACTED:PRIVATE_KEY]\nend\n" {
		t.Errorf("evidence %q", got)
	}
	if got := read(s.names[0]); got != "PASSWORD=made-up\n" { // or the mask would come back as a change
		t.Errorf("file to change %q", got)
	}
}
