package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/journal"
)

func newApprovalHarness(t *testing.T) *harness {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	h.srv.cfg.CooldownSec = 0 // several changes follow each other here
	return h
}

// A node that is taken over can call the socket. It must not get content of its own into a managed file.
func TestApplyFileNeedsApprovalOfTheSteward(t *testing.T) {
	h := newApprovalHarness(t)
	good, evil := []byte("MODE=ok\n"), []byte("MODE=evil\n")
	if err := os.WriteFile(h.target, []byte("before\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	sign := func(from, keyOf, host, repoPath string) *envelope.FileApproval {
		a, err := envelope.NewSigner(from, envelope.Steward, h.keys[keyOf].priv).ApproveFile(host, repoPath, "c0ffee", evil)
		if err != nil {
			t.Fatal(err)
		}
		return &a
	}
	later := h.approve(t, good)
	later.Issued += 1000

	for name, tc := range map[string]struct {
		a      *envelope.FileApproval
		reason string
	}{
		"none":                          {nil, "approval_unsigned"},
		"other content":                 {h.approve(t, good), "approval_content"},
		"signed with the key of a node": {sign("mgmt1", "node1", "node1", testRepoPath), "approval_signature"},
		"a node as Steward":             {sign("node1", "node1", "node1", testRepoPath), "approval_role"},
		"unknown host":                  {sign("ghost", "node1", "node1", testRepoPath), "approval_sender"},
		"for another host":              {sign("mgmt1", "mgmt1", "node3", testRepoPath), "approval_host"},
		"for another file":              {sign("mgmt1", "mgmt1", "node1", "hosts/node1/app.conf"), "approval_path"},
		"time changed":                  {later, "approval_signature"},
	} {
		if got := h.apply(t, evil, tc.a); got.Allowed || got.Reason != tc.reason {
			t.Errorf("%s: got %+v, want denial %q", name, got, tc.reason)
		}
	}
	if got, _ := os.ReadFile(h.target); string(got) != "before\n" {
		t.Fatalf("file changed to %q", got)
	}
	if len(h.act.restarts) != 0 || h.store.calls != 0 {
		t.Fatalf("a refused request took a lease (%d) or restarted %v", h.store.calls, h.act.restarts)
	}
	if _, err := os.Stat(journal.File(h.fence)); !os.IsNotExist(err) {
		t.Fatalf("a refused request is in the journal: %v", err)
	}
	if m := h.srv.Metrics(); !strings.Contains(m, `reason="approval_signature"`) {
		t.Fatalf("no metric for a bad signature:\n%s", m)
	}
}

func TestOlderApprovalIsRefused(t *testing.T) {
	h := newApprovalHarness(t)
	v1, v2 := []byte("V=1\n"), []byte("V=2\n")
	a1 := h.approve(t, v1)
	time.Sleep(2 * time.Millisecond)
	a2 := h.approve(t, v2)

	h.act.failErr = os.ErrDeadlineExceeded
	if got := h.apply(t, v2, a2); got.Status != "failed" {
		t.Fatalf("got %+v", got)
	}
	h.act.failErr = nil
	if got := h.apply(t, v2, a2); got.Status != "ok" {
		t.Fatalf("the change could not be repeated: %+v", got)
	}
	if got := h.apply(t, v1, a1); got.Reason != "approval_older" {
		t.Fatalf("an older version was accepted: %+v", got)
	}

	// The memory survives a restart, and a damaged one closes the door.
	file := filepath.Join(h.fence, "approvals.json")
	if err := (&approvals{path: file}).check(h.target, a1); approvalReason(err) != "approval_older" {
		t.Fatalf("after a restart: %v", err)
	}
	if err := os.WriteFile(file, []byte(`{"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.apply(t, v2, h.approve(t, v2)); got.Reason != "approval_storage" {
		t.Fatalf("worked without its memory: %+v", got)
	}
	if got, _ := os.ReadFile(h.target); string(got) != "V=2\n" {
		t.Fatalf("file is %q", got)
	}
}

// Two requests can both pass the first check. The one that gets the lease last must look again.
func TestApprovalIsCheckedAgainUnderTheLease(t *testing.T) {
	h := newApprovalHarness(t)
	old := h.approve(t, []byte("V=1\n"))
	time.Sleep(2 * time.Millisecond)
	newer := h.approve(t, []byte("V=2\n"))
	l := h.srv.used
	if err := l.check(h.target, old); err != nil {
		t.Fatal(err)
	}
	if err := l.use(h.target, newer); err != nil {
		t.Fatal(err)
	}
	if err := l.use(h.target, old); approvalReason(err) != "approval_older" {
		t.Fatalf("got %v", err)
	}
}

func TestFilePolicyNeedsRepoPath(t *testing.T) {
	for _, p := range []string{"", "db.conf", "hosts/node3/db.conf", "hosts/node1/../node3/db.conf", "hosts/node1/"} {
		_, err := NewServer(Config{Host: "node1", AllowedUIDs: []uint32{1}, AllowFiles: []FilePolicy{{LocalPath: "/etc/db.conf", RepoPath: p}}}, Deps{})
		if err == nil {
			t.Errorf("repo_path %q accepted", p)
		}
	}
}

func TestNoTrustedKeysNoFiles(t *testing.T) {
	h := newApprovalHarness(t)
	h.srv.deps.Keys = nil
	if got := h.apply(t, []byte("x"), h.approve(t, []byte("x"))); got.Reason != "approval_setup" {
		t.Fatalf("got %+v", got)
	}
}
