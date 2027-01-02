package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, block := range []string{"", "authority: {mode: observe}", "authority: {mode: shadow}", "authority: {mode: disabled}"} {
		path := filepath.Join(t.TempDir(), "test.yml")
		if err := os.WriteFile(path, []byte("host: fixture\ngitops: {pull_enabled: true}\n"+block), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-c", path}
		ctx := context.Background()
		for _, err := range []error{
			cmdPropose(ctx, append(args, "--file", "hosts/fixture/conf")),
			cmdConverge(ctx, args),
			cmdSnapshotReq(ctx, append(args, "--hv", "hv")),
			cmdKB(ctx, append([]string{"sync"}, args...)),
			cmdKB(ctx, append([]string{"reindex"}, args...)),
			cmdKB(ctx, append(append([]string{"revoke"}, args...), "-id", "ab-1")),
		} {
			if err == nil || !strings.HasPrefix(err.Error(), "authority ") {
				t.Fatalf("%q: expected denial before I/O, got %v", block, err)
			}
		}
	}
}

func TestDisabledPerimeter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perimeter.yml")
	if err := os.WriteFile(path, []byte("authority: {mode: disabled}"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-c", path}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cmdPerimeter(ctx, args); err != nil {
		t.Fatalf("disabled service should stop cleanly on cancellation: %v", err)
	}
	if err := cmdPerimeter(context.Background(), append(args, "--once")); err != errDisabled {
		t.Fatalf("disabled one-shot probe should be refused: %v", err)
	}
}

func TestDisabledExecd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execd.yml")
	if err := os.WriteFile(path, []byte("authority: {mode: disabled}\nhost: node1\nallowed_uids: [1000]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdExecd(context.Background(), []string{"-c", path}); err != errDisabled {
		t.Fatalf("expected errDisabled for disabled execd, got %v", err)
	}
}

func TestExecdFilesNeedTrustedKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execd.yml")
	cfg := "authority: {mode: observe}\nhost: node1\nallowed_uids: [1000]\nallow_files: [{local_path: /etc/db.conf, repo_path: hosts/node1/db.conf}]\n"
	for extra, want := range map[string]string{"": "needs trusted_keys_file", "trusted_keys_file: /nonexistent\n": "trusted keys"} {
		if err := os.WriteFile(path, []byte(cfg+extra), 0600); err != nil {
			t.Fatal(err)
		}
		if err := cmdExecd(context.Background(), []string{"-c", path}); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
}

func TestDisabledReviewer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reviewer.yml")
	if err := os.WriteFile(path, []byte("authority: {mode: disabled}\nhost: node1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdReviewer(context.Background(), []string{"-c", path}); err != errDisabled {
		t.Fatalf("got %v", err)
	}
}
