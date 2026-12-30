package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The AI service reports a damaged budget while no node asks for a session, also in observe mode.
func TestAIReportsItsBudget(t *testing.T) {
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }() // cmdAI hides the memory
	for content, want := range map[string]string{"{}": "1", "{": "0"} {
		dir, err := os.MkdirTemp("/tmp", "rhizod-ai-") // the path of a socket must be short
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		file := func(name, text string) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		cfg := file("ai.yaml", fmt.Sprintf("authority: {mode: observe}\nhost: node1\nallowed_uids: [1]\nbudget_file: %s\nmetrics_file: %s/m.prom\nbrain: {socket: %s/s}\n", file("budget", content), dir, dir))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cmdAI(ctx, []string{"-c", cfg}) }()
		var text []byte
		for end := time.Now().Add(5 * time.Second); len(text) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			text, _ = os.ReadFile(filepath.Join(dir, "m.prom"))
		}
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if !strings.Contains(string(text), `rhizod_budget_usable{role="ai"} `+want+"\n") {
			t.Errorf("budget %q, want %s:\n%s", content, want, text)
		}
	}
}
