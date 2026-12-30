package gitops

import (
	"context"
	"encoding/json"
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
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"gopkg.in/yaml.v3"
)

func initTestRepo(t *testing.T, dir string) string {
	t.Helper()
	repo := filepath.Join(dir, "repo")
	for _, sub := range []string{"hosts/node1", "hosts/node3"} {
		if err := os.MkdirAll(filepath.Join(repo, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "hosts/node1/db.conf"), []byte("BROKEN_FLAG=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "hosts/node3/app.conf"), []byte("MODE=ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s (%v)", args, out, err)
		}
	}
	run("init", "-b", "main")
	run("config", "user.name", "test")
	run("config", "user.email", "test@mesh.example")
	run("add", ".")
	run("commit", "-m", "baseline")
	return repo
}

func TestTwoKeyPeerGitOps(t *testing.T) {
	dir := t.TempDir()
	repo := initTestRepo(t, dir)

	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "mgmt1"})
	defer stop()
	sw := controltest.New(t)
	nc, err := nervous.Connect(nervous.Config{Gate: authority.New("steward", authority.Enforce), URL: url, CAFile: ca,
		CertFile: certs["mgmt1"][0], KeyFile: certs["mgmt1"][1], Control: sw.Host()})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	sw.Start(t, nc)

	// Generate Ed25519 keys.
	node1Key := filepath.Join(dir, "node1.key")
	node3Key := filepath.Join(dir, "node3.key")
	monKey := filepath.Join(dir, "mon.key")
	node1Pub, _ := GenerateKeypair(node1Key)
	node3Pub, _ := GenerateKeypair(node3Key)
	monPub, _ := GenerateKeypair(monKey)

	trustPath := filepath.Join(dir, "trusted.yaml")
	trustData, _ := yaml.Marshal(map[string]any{
		"hosts": []TrustedHost{
			{Host: "node1", Hypervisor: "hv1", PubKeyB64: node1Pub, Roles: []string{envelope.Node}},
			{Host: "node3", Hypervisor: "hv2", PubKeyB64: node3Pub, Roles: []string{envelope.Reviewer}},
			{Host: "mgmt1", Hypervisor: "hv2", PubKeyB64: monPub, Roles: []string{envelope.Steward}},
		},
	})
	_ = os.WriteFile(trustPath, trustData, 0o644)

	// Mock OpenRouter reviewer returning APPROVE.
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": `{"decision":"APPROVE","critique":"Minimal safe fix clearing BROKEN_FLAG"}`,
			}}},
			"usage": map[string]int{"prompt_tokens": 80, "completion_tokens": 20},
		})
	}))
	defer llmSrv.Close()

	// Test diff builder + validator + commit trailers + negative scope/T3 + same-HV check.
	diff, err := BuildUnifiedDiff("hosts/node1/db.conf", "BROKEN_FLAG=1\n", "BROKEN_FLAG=0\n")
	if err != nil {
		t.Fatal(err)
	}
	node1Priv, _ := LoadPrivateKey(node1Key)
	node3Priv, _ := LoadPrivateKey(node3Key)
	monPriv, _ := LoadPrivateKey(monKey)
	trust, _ := LoadTrustStore(trustPath)

	s := &Steward{nc: nc, gate: authority.New("steward", authority.Enforce),
		cfg:     StewardConfig{Host: "mgmt1", RepoDir: repo, SeenFile: filepath.Join(dir, "seen")},
		priv:    monPriv,
		trust:   trust,
		pending: make(map[string]pendingReview),
		done:    make(map[string]bool),
	}

	// 1. Valid node1 proposal passes policy gate.
	p := Proposal{
		ProposalID:     "prop-1",
		IncidentID:     protocol.NewIncidentID(),
		Host:           "node1",
		Hypervisor:     "hv1",
		Files:          []string{"hosts/node1/db.conf"},
		Diff:           diff,
		SymptomSummary: "Clear BROKEN_FLAG=1 to restore demo-db",
		BaseSHA256:     map[string]string{"hosts/node1/db.conf": ContentHash("BROKEN_FLAG=1\n")},
		Timestamp:      time.Now().UTC(),
	}
	p.ProposerSig = SignCanonical(node1Priv, p.CanonicalBytes())
	if err := s.validateProposal(p); err != nil {
		t.Fatalf("expected valid proposal to pass gate, got: %v", err)
	}

	// 2. Scope violation: node1 tries to edit node3's file.
	badDiff, _ := BuildUnifiedDiff("hosts/node3/app.conf", "MODE=ok\n", "MODE=bad\n")
	badScope := p
	badScope.Files = []string{"hosts/node3/app.conf"}
	badScope.Diff = badDiff
	badScope.ProposerSig = SignCanonical(node1Priv, badScope.CanonicalBytes())
	if err := s.validateProposal(badScope); err == nil {
		t.Fatal("expected scope violation to be rejected")
	}

	// 3. T3 violation: node1 tries to edit its own vault file.
	t3Diff, _ := BuildUnifiedDiff("hosts/node1/vault.yml", "a\n", "b\n")
	badT3 := p
	badT3.Files = []string{"hosts/node1/vault.yml"}
	badT3.Diff = t3Diff
	badT3.ProposerSig = SignCanonical(node1Priv, badT3.CanonicalBytes())
	if err := s.validateProposal(badT3); err == nil {
		t.Fatal("expected T3 path edit to be rejected")
	}

	// 4. Reviewer evaluation via mock OpenAI server.
	rev := &Reviewer{gate: authority.New("reviewer", authority.Enforce),
		host:       "node3",
		hypervisor: "hv2",
		cfg:        ReviewConfig{PrimaryURL: llmSrv.URL, PrimaryModel: "test-model", MaxCloudPerDay: 20},
		priv:       node3Priv,
		cloud:      budget.Open(filepath.Join(dir, "cloud")),
		trust:      trust,
		http:       &http.Client{Timeout: 5 * time.Second},
	}
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	dec, crit, _, _, _ := rev.evaluate(context.Background(), p)
	if dec != "APPROVE" {
		t.Fatalf("expected APPROVE, got %s (%s)", dec, crit)
	}

	// 5. Commit with all 3 signatures and verify trailers.
	req, err := s.reviewRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	verdict := PeerVerdict{
		ProposalID:         p.ProposalID,
		ProposalDigest:     p.Digest(),
		IncidentID:         p.IncidentID,
		ReviewerHost:       "node3",
		ReviewerHypervisor: "hv2",
		Decision:           dec,
		Critique:           crit,
		Model:              "test-model",
		Timestamp:          time.Now().UTC(),
	}
	coSign(t, &verdict, node3Priv, req)

	// The repository got another owner, or came from a backup: git's notes about the files are out of date.
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(repo, p.Files[0]), past, past); err != nil {
		t.Fatal(err)
	}
	// A commit that fails leaves nothing behind that stops the next one.
	hook := filepath.Join(repo, ".git/hooks/pre-commit")
	_ = os.MkdirAll(filepath.Dir(hook), 0o755)
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyAndCommit(context.Background(), req, verdict); err == nil {
		t.Fatal("the hook did not stop the commit")
	}
	if out, err := exec.Command("git", "-C", repo, "status", "--porcelain").Output(); err != nil || len(out) > 0 {
		t.Fatalf("left behind: %s (%v)", out, err)
	}
	_ = os.Remove(hook)
	sha, err := s.applyAndCommit(context.Background(), req, verdict)
	if err != nil {
		t.Fatalf("applyAndCommit: %v", err)
	}
	logOut, err := exec.Command("git", "-C", repo, "log", "-1", "--format=%B", sha).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Incident-ID:", "Proposer-Sig:", "Gate-Sig:", "Peer-Reviewer: node3 (hv2)", "Peer-Sig:"} {
		if !strings.Contains(string(logOut), want) {
			t.Fatalf("commit message missing trailer %q:\n%s", want, string(logOut))
		}
	}

	// 6. The change did not help. Only its host gets it back, only this one, only while nothing came after it, and once.
	file := filepath.Join(repo, p.Files[0])
	read := func() string { b, _ := os.ReadFile(file); return string(b) }
	u := Undo{ProposalID: p.ProposalID, IncidentID: p.IncidentID, Host: "node1"}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	merged := git("rev-parse", "HEAD")
	refused := func(what, why string, u Undo) {
		t.Helper()
		at := git("rev-parse", "HEAD")
		if _, _, err := s.undo(context.Background(), u); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("%s: %v", what, err)
		}
		if got := git("rev-parse", "HEAD"); got != at || git("status", "--porcelain") != "" {
			t.Fatalf("%s has changed the repository", what)
		}
	}
	refused("another host", "no such change", Undo{ProposalID: p.ProposalID, Host: "node3"})
	refused("another proposal", "no such change", Undo{ProposalID: "prop-2", Host: "node1"})
	refused("a path as host", "invalid", Undo{ProposalID: p.ProposalID, Host: "../node1"})
	refused("a pattern as proposal", "invalid", Undo{ProposalID: "prop-.", Host: "node1"})
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	refused("a commit that fails", "git commit", u)
	_ = os.Remove(hook)
	if err := os.WriteFile(file, []byte("BROKEN_FLAG=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("commit", "-qam", "a person knows better")
	refused("a file that was changed again", "changed again", u)
	git("reset", "-q", "--hard", merged)
	t.Setenv("GIT_COMMITTER_DATE", time.Now().Add(-2*MaxUndoAge).Format(time.RFC3339))
	git("commit", "-q", "--amend", "--no-edit")
	refused("an old change", "too old", u)
	os.Unsetenv("GIT_COMMITTER_DATE")
	git("reset", "-q", "--hard", merged)
	if _, files, err := s.undo(context.Background(), u); err != nil || len(files) != 1 || read() != "BROKEN_FLAG=1\n" || git("status", "--porcelain") != "" {
		t.Fatalf("undo: %v, %v, %q", err, files, read())
	}
	if msg := git("log", "-1", "--format=%B"); !strings.HasPrefix(msg, "rhizod-undo(node1): ") || !strings.Contains(msg, "Undoes-Commit: "+merged) {
		t.Fatal(msg)
	}
	refused("the same again", "changed again", u)
}

// A verdict counts only for the content that was reviewed, and a proposal ID only once.
func TestVerdictIsBoundToContent(t *testing.T) {
	a := Proposal{ProposalID: "x", IncidentID: "i", Host: "node3", Hypervisor: "hv2", Files: []string{"f"}, Diff: "good", Timestamp: time.Now()}
	for name, edit := range map[string]func(*Proposal){
		"diff": func(p *Proposal) { p.Diff = "bad" }, "files": func(p *Proposal) { p.Files = []string{"g"} }, "summary": func(p *Proposal) { p.SymptomSummary = "s" },
		"check": func(p *Proposal) { p.CheckOutput = "s" }, "time": func(p *Proposal) { p.Timestamp = p.Timestamp.Add(1) }, "base": func(p *Proposal) { p.BaseCommit = "b" }, "base hash": func(p *Proposal) { p.BaseSHA256 = map[string]string{"f": "h"} },
	} {
		b := a
		edit(&b)
		if a.Digest() == b.Digest() {
			t.Errorf("%s is not part of the digest", name)
		}
	}
	// Before, a verdict with NULs in its critique was also a valid proposal by the reviewer.
	v := PeerVerdict{ProposalID: "x", IncidentID: "i", ReviewerHost: "node3", ReviewerHypervisor: "hv2", Decision: "REJECT", Critique: "f\x00DIFF\x00sum"}
	p := Proposal{ProposalID: "x", IncidentID: "i", Host: "node3", Hypervisor: "hv2", BaseCommit: "REJECT", Files: []string{"f"}, Diff: "DIFF", SymptomSummary: "sum"}
	if string(v.CanonicalBytes()) == string(p.CanonicalBytes()) {
		t.Fatal("a verdict is also a proposal")
	}
}
