package brain

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
)

func startService(t *testing.T, script string, mode authority.Mode, uid uint32) (node *Runner, dir string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rhizod-ai-") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENROUTER_API_KEY", "k")
	sock := filepath.Join(dir, "s")
	svc := Service{Allowed: []uint32{uid}, Runner: New(Config{Budget: budget.Open(filepath.Join(dir, "service")), Gate: authority.New("ai", mode),
		PiBin: writeFakePi(t, dir, script), AgentHome: dir, FallbackModel: "m", CooldownSec: 1}, nil)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Serve(ctx, sock) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		os.RemoveAll(dir)
	})
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if fi, err := os.Stat(sock); err == nil && fi.Mode().Perm() == 0o660 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the service did not start")
		}
	}
	return New(Config{Socket: sock, Budget: budget.Open(filepath.Join(dir, "node")), Gate: authority.New("serve", authority.Enforce), PiBin: "/bin/false", CooldownSec: 1}, nil), dir
}

// The node gets the same answer from the service as from a session of its own.
func TestServiceSuggests(t *testing.T) {
	me := uint32(os.Getuid())
	inc := Incident{Host: "node1", Unit: "u", Notes: "remembered", Evidence: []File{{"journal.txt", "boom"}}, Files: []File{{"/etc/app.conf", "A=1\n"}}}
	t.Run("change", func(t *testing.T) {
		node, dir := startService(t, `echo "$*" > "$HOME/prompt"; grep -q boom evidence/journal.txt && sed -i s/A=1/A=2/ files/etc/app.conf`+"\n"+say("CHANGE\nx"), authority.Enforce, me)
		res, err := node.Investigate(context.Background(), inc)
		if err != nil || res.Verdict != "CHANGE" || res.Changes["/etc/app.conf"] != "A=2\n" || len(res.Stages) != 1 {
			t.Fatalf("%v %+v", err, res)
		}
		if p, _ := os.ReadFile(filepath.Join(dir, "prompt")); !strings.Contains(string(p), "remembered") {
			t.Errorf("the notes of the node are missing: %s", p)
		}
	})
	t.Run("other user", func(t *testing.T) {
		node, dir := startService(t, `touch "$HOME/ran"`, authority.Enforce, me+1)
		if _, err := node.Investigate(context.Background(), inc); err == nil || !strings.Contains(err.Error(), "may not") {
			t.Error(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
			t.Error("a session ran")
		}
	})
	t.Run("observe", func(t *testing.T) {
		node, dir := startService(t, `touch "$HOME/ran"`, authority.Observe, me)
		if _, err := node.Investigate(context.Background(), inc); err == nil {
			t.Error("no error")
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
			t.Error("a session ran")
		}
	})
	t.Run("budget", func(t *testing.T) {
		node, dir := startService(t, `touch "$HOME/ran"`, authority.Enforce, me)
		if err := os.WriteFile(filepath.Join(dir, "service"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := node.Investigate(context.Background(), inc)
		if !errors.Is(err, budget.ErrUncounted) || !strings.Contains(err.Error(), "AI service") || !strings.Contains(err.Error(), "damaged") || res.Verdict != "" {
			t.Error(res, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
			t.Error("a session ran")
		}
	})
	t.Run("not running", func(t *testing.T) {
		node := New(Config{Socket: "/tmp/none/s", Budget: budget.Open(filepath.Join(t.TempDir(), "b")), Gate: authority.New("serve", authority.Enforce)}, nil)
		if _, err := node.Investigate(context.Background(), inc); err == nil {
			t.Error("no error")
		}
	})
}

// A pause ends the session in the service at once, and only one runs at a time.
func TestServiceSessionEndsWithItsCaller(t *testing.T) {
	node, dir := startService(t, `echo $$ > "$HOME/pid"; sleep 60`, authority.Enforce, uint32(os.Getuid()))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := node.Investigate(ctx, Incident{Host: "node1", Unit: "u"})
		done <- err
	}()
	pid := ""
	for end := time.Now().Add(5 * time.Second); pid == ""; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(dir, "pid"))
		pid = strings.TrimSpace(string(b))
		if time.Now().After(end) {
			t.Fatal("no session")
		}
	}
	conn, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(`{"Host":"node1","Unit":"v"}` + "\n"))
	var a answer
	if err := json.NewDecoder(conn).Decode(&a); err != nil || !strings.Contains(a.Error, "another session") {
		t.Errorf("%v %+v", err, a)
	}
	cancel()
	if err := <-done; err == nil {
		t.Error("no error")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat("/proc/" + pid); err != nil {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the session is still running")
		}
	}
}
