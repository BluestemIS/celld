package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

// The session suggests a change. The node signs it and waits, and remembers it as a cure only when it has arrived and helped.
func TestSuggestedChange(t *testing.T) {
	for name, arrives := range map[string]bool{"applied": true, "recovered without it": false} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sys := &stubSys{state: "failed"}
			c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
			dir := t.TempDir()
			local, log := filepath.Join(dir, "db.conf"), filepath.Join(dir, "db.log")
			for f, text := range map[string]string{local: "BROKEN=1\n", log: "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("made-up-key-body\n", 4000) + "-----END PRIVATE KEY-----\nbad flag\n"} { // longer than what a session gets
				if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := gitops.GenerateKeypair(dir + "/key"); err != nil {
				t.Fatal(err)
			}
			key, err := gitops.LoadPrivateKey(dir + "/key")
			if err != nil {
				t.Fatal(err)
			}
			c.privKey, c.sign = key, envelope.NewSigner("node1", envelope.Node, key)
			c.cfg.GitOps = GitOpsConfig{AutoPropose: true, ManagedFiles: []gitops.ManagedFile{{RepoPath: "hosts/node1/db.conf", LocalPath: local}, {RepoPath: "hosts/node1/none.conf", LocalPath: dir + "/none"}}}
			c.cfg.Units[0].Evidence = []string{log, "/etc/shadow", dir + "/missing.log"}
			proposals := make(chan *nats.Msg, 9)
			if _, err := nc.SubscribeAll(gitops.SubmitSubject("node1"), func(m *nats.Msg) { proposals <- m }); err != nil {
				t.Fatal(err)
			}
			_ = nc.Conn().Flush()

			pi := filepath.Join(dir, "pi")
			script := "#!/bin/sh\necho x >> " + dir + "/ran\nfind . -type f > " + dir + "/seen\ncat evidence" + log + " > " + dir + "/log\nsed -i s/BROKEN=1/BROKEN=0/ files" + local +
				"\nprintf '%s\\n' '" + `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"CHANGE\nflag"}]}}` + "'\n"
			if err := os.WriteFile(pi, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("OPENROUTER_API_KEY", "test")
			c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: pi, AgentHome: dir, FallbackModel: "m", TimeoutSec: 10, CooldownSec: 1}, nil)
			if err := c.budget.Spend(budget.Restart("demo-db.service", 0, 0)); err != nil { // cooling down, so the session comes first
				t.Fatal(err)
			}
			c.Tick(ctx)
			if a := waitAudit(t, audits, "proposal_submitted"); a.Result != "submitted" {
				t.Fatal(a)
			}
			m := <-proposals
			if b, _ := os.ReadFile(dir + "/log"); !strings.Contains(string(b), "bad flag") || strings.Contains(string(b), "made-up") {
				t.Fatalf("the session got %.200q", b)
			}
			var p gitops.Proposal
			if err := json.Unmarshal(m.Data, &p); err != nil || p.BaseSHA256["hosts/node1/db.conf"] != gitops.ContentHash("BROKEN=1\n") || len(p.BaseSHA256) != 1 {
				t.Fatalf("base of the proposal: %v %v", p.BaseSHA256, err)
			}
			if s := string(m.Data); !strings.Contains(s, "-BROKEN=1") || !strings.Contains(s, "+BROKEN=0") || m.Header.Get(envelope.Header) == "" {
				t.Fatal(s)
			}
			if b, _ := os.ReadFile(local); string(b) != "BROKEN=1\n" || sys.state != "failed" {
				t.Fatalf("the node has applied the change itself: %s", b)
			}
			if b, _ := os.ReadFile(dir + "/seen"); strings.Contains(string(b), "shadow") || !strings.Contains(string(b), "db.log") {
				t.Fatalf("evidence: %s", b)
			}
			time.Sleep(1100 * time.Millisecond)
			c.Tick(ctx) // the cooldown of the sessions is over, but the suggestion is under review
			if b, _ := os.ReadFile(dir + "/ran"); strings.Count(string(b), "x") != 1 || len(proposals) != 0 {
				t.Fatalf("%q sessions, %d more proposals", b, len(proposals))
			}

			if arrives {
				if err := os.WriteFile(local, []byte("BROKEN=0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			sys.mu.Lock()
			sys.state = "active"
			sys.mu.Unlock()
			c.Tick(ctx)
			c.audit(protocol.AuditEvent{Event: "mark"})
			cured := false
			for a := range audits {
				if a.Event == "mark" {
					break
				}
				cured = cured || a.Event == "t2_fixed"
			}
			if cured != arrives || c.suggested["demo-db.service"] == nil { // kept: it is on trial, or can still arrive
				t.Errorf("counted as a cure: %t, want %t", cured, arrives)
			}
		})
	}
}

// A refusal comes back signed by the Steward. Then the node tries again soon, three times, and tells the session why.
func TestRefusedChangeIsSuggestedAgain(t *testing.T) {
	old := retryAfter
	retryAfter = 1500 * time.Millisecond
	t.Cleanup(func() { retryAfter = old })
	ctx, dir := context.Background(), t.TempDir()
	c, nc, _, audits := newDurabilityTestNode(t, &stubSys{state: "failed"}, authority.Enforce)
	key := func(name string) (ed25519.PrivateKey, string) {
		pub, err := gitops.GenerateKeypair(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		k, err := gitops.LoadPrivateKey(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return k, pub
	}
	nodeKey, nodePub := key("node")
	stewKey, stewPub := key("steward")
	otherKey, _ := key("other")
	trust, _ := json.Marshal(map[string]any{"hosts": []map[string]any{{"host": "node1", "hypervisor": "h1", "pubkey": nodePub, "roles": []string{"node"}},
		{"host": "mgmt1", "hypervisor": "h1", "pubkey": stewPub, "roles": []string{"steward"}}}})
	if err := os.WriteFile(dir+"/trust.yaml", trust, 0o600); err != nil {
		t.Fatal(err)
	}
	ts, err := gitops.LoadTrustStore(dir + "/trust.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.guard, err = envelope.NewGuard("converge", dir+"/seen", ts); err != nil {
		t.Fatal(err)
	}
	local := dir + "/db.conf"
	if err := os.WriteFile(local, []byte("BROKEN=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.privKey, c.sign = nodeKey, envelope.NewSigner("node1", envelope.Node, nodeKey)
	c.cfg.GitOps = GitOpsConfig{AutoPropose: true, GateHost: "mgmt1", ManagedFiles: []gitops.ManagedFile{{RepoPath: "hosts/node1/db.conf", LocalPath: local}}}
	proposals := make(chan string, 9)
	if _, err := nc.SubscribeAll(gitops.SubmitSubject("node1"), func(m *nats.Msg) {
		var e struct {
			ID string `json:"proposal_id"`
		}
		_ = json.Unmarshal(m.Data, &e)
		proposals <- e.ID
	}); err != nil {
		t.Fatal(err)
	}
	_ = nc.Conn().Flush()
	pi := dir + "/pi"
	script := "#!/bin/sh\necho \"$@\" > " + dir + "/prompt\nsed -i s/BROKEN=1/BROKEN=0/ files" + local +
		"\nprintf '%s\\n' '" + `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"CHANGE\nflag"}]}}` + "'\n"
	if err := os.WriteFile(pi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENROUTER_API_KEY", "test")
	c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: pi, AgentHome: dir, FallbackModel: "m", TimeoutSec: 10, CooldownSec: 1}, nil)
	answer := func(k ed25519.PrivateKey, id, about, status string) {
		t.Helper()
		if err := envelope.NewSigner("mgmt1", envelope.Steward, k).Publish(nc.Conn(), envelope.Result, gitops.ResultSubject(id),
			gitops.ProposalResult{ProposalID: about, IncidentID: "i", Host: "node1", Status: status, Reason: "looks odd", Timestamp: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		_ = nc.Conn().Flush()
	}
	suggest := func(want bool) string {
		t.Helper()
		if err := c.budget.Spend(budget.Restart("demo-db.service", 0, 0)); err != nil {
			t.Fatal(err)
		}
		c.Tick(ctx)
		select {
		case id := <-proposals:
			if !want {
				t.Fatal("suggested too early")
			}
			return id
		case <-time.After(500 * time.Millisecond):
			if want {
				t.Fatal("no suggestion")
			}
			return ""
		}
	}

	id := suggest(true)
	if b, _ := os.ReadFile(dir + "/prompt"); strings.Contains(string(b), "refused by the review") {
		t.Fatal("told of a refusal before there was one")
	}
	answer(otherKey, id, id, "peer_rejected") // forged
	answer(stewKey, id, "another", "peer_rejected")
	answer(stewKey, id, id, "merged")
	time.Sleep(retryAfter + 100*time.Millisecond)
	suggest(false)
	for n := 1; n <= quickRefusals; n++ {
		answer(stewKey, id, id, "peer_rejected")
		if a := waitAudit(t, audits, "proposal_refused"); !strings.Contains(a.Detail, "looks odd") || !strings.Contains(a.Detail, fmt.Sprintf("refusals=%d ", n)) {
			t.Fatalf("%+v", a)
		}
		suggest(false)
		time.Sleep(retryAfter)
		if n == quickRefusals {
			suggest(false) // from now on the long pause
			break
		}
		id = suggest(true)
		if b, _ := os.ReadFile(dir + "/prompt"); !strings.Contains(string(b), `"looks odd"`) {
			t.Fatalf("the session was not told why: %s", b)
		}
	}
	c.mu.Lock()
	left := c.suggested["demo-db.service"].wait()
	c.suggested["demo-db.service"].at = time.Now().Add(-gitops.MaxPendingAge)
	c.mu.Unlock()
	if left < gitops.MaxPendingAge-time.Minute {
		t.Errorf("only %s until the next try", left)
	}
	suggest(true)
}

// A change that is in place and does not help is taken back. Then the node tries something else.
func TestChangeThatDoesNotHelpIsUndone(t *testing.T) {
	oldRetry, oldTrial := retryAfter, trialTime
	retryAfter, trialTime = 1500*time.Millisecond, time.Second
	t.Cleanup(func() { retryAfter, trialTime = oldRetry, oldTrial })
	ctx, dir := context.Background(), t.TempDir()
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	key := func(name string) (ed25519.PrivateKey, string) {
		pub, err := gitops.GenerateKeypair(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		k, err := gitops.LoadPrivateKey(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return k, pub
	}
	nodeKey, nodePub := key("node")
	stewKey, stewPub := key("steward")
	trust, _ := json.Marshal(map[string]any{"hosts": []map[string]any{{"host": "node1", "hypervisor": "h1", "pubkey": nodePub, "roles": []string{"node"}},
		{"host": "mgmt1", "hypervisor": "h1", "pubkey": stewPub, "roles": []string{"steward"}}}})
	if err := os.WriteFile(dir+"/trust.yaml", trust, 0o600); err != nil {
		t.Fatal(err)
	}
	ts, err := gitops.LoadTrustStore(dir + "/trust.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.guard, err = envelope.NewGuard("converge", dir+"/seen", ts); err != nil {
		t.Fatal(err)
	}
	local := dir + "/db.conf"
	if err := os.WriteFile(local, []byte("BROKEN=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.privKey, c.sign = nodeKey, envelope.NewSigner("node1", envelope.Node, nodeKey)
	c.cfg.GitOps = GitOpsConfig{AutoPropose: true, GateHost: "mgmt1", ManagedFiles: []gitops.ManagedFile{{RepoPath: "hosts/node1/db.conf", LocalPath: local}}}
	proposals, undos := make(chan string, 9), make(chan string, 9)
	if _, err := nc.SubscribeAll(gitops.SubmitSubject("node1"), func(m *nats.Msg) {
		var e struct {
			ID string `json:"proposal_id"`
		}
		_ = json.Unmarshal(m.Data, &e)
		if envelope.Claims(envelope.Undo, m) {
			undos <- e.ID
			return
		}
		proposals <- e.ID
	}); err != nil {
		t.Fatal(err)
	}
	_ = nc.Conn().Flush()
	pi := dir + "/pi"
	script := "#!/bin/sh\necho \"$@\" > " + dir + "/prompt\nsed -i s/BROKEN=1/BROKEN=0/ files" + local +
		"\nprintf '%s\\n' '" + `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"CHANGE\nflag"}]}}` + "'\n"
	if err := os.WriteFile(pi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENROUTER_API_KEY", "test")
	c.brain = brain.New(brain.Config{Gate: nc.Gate(), Budget: c.budget, Enabled: true, PiBin: pi, AgentHome: dir, FallbackModel: "m", TimeoutSec: 10, CooldownSec: 1}, nil)
	set := func(state, text string) {
		t.Helper()
		sys.mu.Lock()
		sys.state = state
		sys.mu.Unlock()
		if err := os.WriteFile(local, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tick := func() {
		t.Helper()
		if err := c.budget.Spend(budget.Restart("demo-db.service", 0, 0)); err != nil {
			t.Fatal(err)
		}
		c.Tick(ctx)
		_ = nc.Conn().Flush()
		time.Sleep(100 * time.Millisecond)
	}
	next := func(ch chan string, want bool, what string) (id string) {
		t.Helper()
		select {
		case id = <-ch:
			if !want {
				t.Fatalf("%s: too early or not wanted", what)
			}
		case <-time.After(300 * time.Millisecond):
			if want {
				t.Fatalf("no %s", what)
			}
		}
		return id
	}

	// While it is not in place, a failing unit says nothing about the change.
	tick()
	id := next(proposals, true, "suggestion")
	time.Sleep(trialTime)
	tick()
	next(undos, false, "undo of a change that has not arrived")

	// In place, and an upstream is down: not the fault of the change.
	set("failed", "BROKEN=0\n")
	tick()
	time.Sleep(trialTime)
	c.excused("demo-db.service")
	tick()
	next(undos, false, "undo while an upstream is down")
	time.Sleep(trialTime)
	// The node starts again just before the end. The trial starts again too, and is not forgotten.
	restart := func() *suggestion {
		t.Helper()
		c.suggested["demo-db.service"].forget()
		c.suggested = map[string]*suggestion{}
		c.restore()
		return c.suggested["demo-db.service"]
	}
	restart()
	tick()
	next(undos, false, "undo at once after a restart")
	time.Sleep(trialTime)
	tick()
	if got := next(undos, true, "undo"); got != id {
		t.Fatalf("undo of %s, want %s", got, id)
	}
	if a := waitAudit(t, audits, "change_did_not_help"); !strings.Contains(a.Detail, "refusals=1 ") {
		t.Fatalf("%+v", a)
	}
	tick()
	next(undos, false, "second undo")
	next(proposals, false, "suggestion at once")
	if err := envelope.NewSigner("mgmt1", envelope.Steward, stewKey).Publish(nc.Conn(), envelope.Result, gitops.ResultSubject(id),
		gitops.ProposalResult{ProposalID: id, Host: "node1", Status: "undone", Timestamp: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	waitAudit(t, audits, "change_undone")
	if s := restart(); s == nil || s.refusals != 1 || s.undos != 1 || s.wait() <= 0 || s.refusal() == "" {
		t.Fatalf("forgotten in a restart: %+v", s)
	}

	// The next session is told, and its change helps.
	set("failed", "BROKEN=1\n")
	time.Sleep(retryAfter)
	tick()
	next(proposals, true, "second suggestion")
	if b, _ := os.ReadFile(dir + "/prompt"); !strings.Contains(string(b), "it was taken back") || !strings.Contains(string(b), "BROKEN=0") {
		t.Fatalf("the session was not told: %s", b)
	}
	set("active", "BROKEN=0\n")
	tick()
	waitAudit(t, audits, "t2_fixed")
	// Healthy for a moment only does not count.
	set("failed", "BROKEN=0\n")
	tick()
	time.Sleep(trialTime / 2)
	set("active", "BROKEN=0\n")
	tick()
	time.Sleep(trialTime / 2)
	set("failed", "BROKEN=0\n")
	tick()
	next(undos, true, "undo of a change that helped for a moment only")
	set("active", "BROKEN=1\n")
	tick()
	if c.suggested["demo-db.service"] != nil {
		t.Error("the suggestion that was taken back is kept while the unit is healthy")
	}
}

// What was not written down cannot be taken back, so it is not suggested. What is old, unknown or broken is not restored.
func TestSuggestionsOnDisk(t *testing.T) {
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "failed"}, authority.Enforce)
	const unit = "demo-db.service"
	put := func(s *suggestion, unit string) {
		t.Helper()
		c.suggested = map[string]*suggestion{unit: s}
		if err := c.saveLocked(); err != nil {
			t.Fatal(err)
		}
		c.suggested = map[string]*suggestion{}
		c.restore()
	}
	for _, x := range []struct {
		age  time.Duration
		unit string
		want bool
	}{{0, unit, true}, {gitops.MaxUndoAge - time.Minute, unit, true}, {gitops.MaxUndoAge + time.Minute, unit, false}, {-time.Hour, unit, false}, {0, "other.service", false}} {
		put(&suggestion{id: "p", at: time.Now().Add(-x.age), result: brain.Result{Changes: map[string]string{"/x": "y"}}}, x.unit)
		if got := c.suggested[x.unit]; (got != nil) != x.want || got != nil && got.result.Changes["/x"] != "y" {
			t.Errorf("%s %s: %+v", x.age, x.unit, got)
		}
	}
	if fi, err := os.Stat(c.trials); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if err := os.WriteFile(c.trials, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.suggested = map[string]*suggestion{}
	if c.restore(); len(c.suggested) != 0 {
		t.Error("restored from a broken file")
	}

	dir := t.TempDir()
	if _, err := gitops.GenerateKeypair(dir + "/key"); err != nil {
		t.Fatal(err)
	}
	key, err := gitops.LoadPrivateKey(dir + "/key")
	if err != nil {
		t.Fatal(err)
	}
	local := dir + "/db.conf"
	if err := os.WriteFile(local, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.privKey, c.sign = key, envelope.NewSigner("node1", envelope.Node, key)
	c.cfg.GitOps = GitOpsConfig{AutoPropose: true, ManagedFiles: []gitops.ManagedFile{{RepoPath: "hosts/node1/db.conf", LocalPath: local}}}
	res := brain.Result{Verdict: "CHANGE", Changes: map[string]string{local: "b\n"}}
	good := c.trials
	c.trials = dir + "/missing/suggestions.json"
	if c.propose(context.Background(), c.cfg.Units[0], "i", "d", res) || c.suggested[unit] != nil {
		t.Error("suggested a change that it could not write down")
	}
	c.trials = good
	if !c.propose(context.Background(), c.cfg.Units[0], "i", "d", res) || c.suggested[unit] == nil {
		t.Error("not suggested")
	}
}
