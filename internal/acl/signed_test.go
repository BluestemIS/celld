package acl_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

// oneGuest is a hypervisor with the guest node1.
type oneGuest struct {
	sync.Mutex
	calls []string
	snaps []warden.SnapshotInfo
}

func (g *oneGuest) call(s string) error {
	g.Lock()
	defer g.Unlock()
	g.calls = append(g.calls, s)
	return nil
}
func (g *oneGuest) all() string { g.Lock(); defer g.Unlock(); return strings.Join(g.calls, " ") }
func (g *oneGuest) ListInstances(context.Context) ([]warden.InstanceInfo, error) {
	g.Lock()
	defer g.Unlock()
	return []warden.InstanceInfo{{Name: "node1", Status: "Running", Type: "container", Config: map[string]string{"volatile.uuid": "x"}, Snapshots: slices.Clone(g.snaps)}}, nil
}
func (g *oneGuest) StopInstance(_ context.Context, i string) error { return g.call("stop:" + i) }
func (g *oneGuest) CreateSnapshot(_ context.Context, i, name string) error {
	g.Lock()
	g.snaps = append(g.snaps, warden.SnapshotInfo{Name: name, CreatedAt: time.Now()})
	g.Unlock()
	return g.call("snapshot:" + i)
}
func (g *oneGuest) RestoreSnapshot(_ context.Context, i, _ string) error {
	return g.call("restore:" + i)
}
func (g *oneGuest) DeleteSnapshot(_ context.Context, i, _ string) error { return g.call("delete:" + i) }
func (g *oneGuest) StartInstance(_ context.Context, i string) error     { return g.call("start:" + i) }
func (g *oneGuest) RestartInstance(_ context.Context, i string) error   { return g.call("restart:" + i) }
func (g *oneGuest) CaptureLogs(context.Context, string) string          { return "" }
func (g *oneGuest) ZPoolHealthy(context.Context) (bool, string)         { return true, "" }
func (g *oneGuest) Settled(context.Context, string) error               { return nil }
func (g *oneGuest) BackupActive(context.Context) bool                   { return false }

type countUnits struct{ restarts atomic.Int32 }

func (*countUnits) IsActive(context.Context, string) (string, error) { return "active", nil }
func (u *countUnits) Restart(context.Context, string) error          { u.restarts.Add(1); return nil }

// The real Steward, reviewer, converger and warden work over three brokers with an account for each identity.
// Then somebody with every mesh identity, but no signing key, sends all recorded messages again.
func TestSignedMessagesOverMesh(t *testing.T) {
	m := startMesh(t)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })
	start := func(run func(context.Context) error) {
		running.Add(1)
		go func() {
			defer running.Done()
			if err := run(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	connect := func(identity, role string) *nervous.Client {
		crt, key := m.cert(t, identity+"."+dom, time.Hour)
		c, err := nervous.Connect(nervous.Config{Gate: authority.New(role, authority.Enforce), URL: m.urls, CertFile: crt, KeyFile: key, CAFile: m.ca, Name: identity, Control: m.sw.Host()})
		if err != nil {
			t.Fatalf("%s: %v", identity, err)
		}
		t.Cleanup(c.Close)
		return c
	}
	file := func(name string) string { return filepath.Join(m.dir, name) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	var hosts []gitops.TrustedHost
	for _, h := range []gitops.TrustedHost{
		{Host: "node1", Hypervisor: "hv1", Roles: []string{envelope.Node}}, {Host: "node3", Hypervisor: "hv2", Roles: []string{envelope.Node}},
		{Host: "hv1", Hypervisor: "hv1", Roles: []string{envelope.Warden}}, {Host: "mgmt1", Hypervisor: "hv2", Roles: []string{envelope.Steward}},
		{Host: "node1", Hypervisor: "hv1", Roles: []string{envelope.Reviewer}},
	} {
		name := h.Host
		if h.Roles[0] == envelope.Reviewer {
			name = "reviewer." + name
		}
		pub, err := gitops.GenerateKeypair(file(name + ".ed25519"))
		must(err)
		h.PubKeyB64 = pub
		hosts = append(hosts, h)
	}
	td, _ := yaml.Marshal(map[string]any{"hosts": hosts})
	must(os.WriteFile(file("trusted.yaml"), td, 0o600))
	trust, err := gitops.LoadTrustStore(file("trusted.yaml"))
	must(err)
	signer := func(host, role string) *envelope.Signer {
		key, err := gitops.LoadPrivateKey(file(host + ".ed25519"))
		must(err)
		return envelope.NewSigner(host, role, key)
	}

	repo := file("repo")
	must(os.MkdirAll(filepath.Join(repo, "hosts/node3"), 0o755))
	must(os.WriteFile(filepath.Join(repo, "hosts/node3/app.conf"), []byte("MODE=old\n"), 0o600))
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@test.lan"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	git("config", "user.name", "test")
	git("config", "user.email", "test@test.lan")
	git("add", ".")
	git("commit", "-q", "-m", "base")

	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": `{"decision":"APPROVE","critique":"ok"}`}}}})
	}))
	t.Cleanup(llm.Close)
	t.Setenv("OPENROUTER_API_KEY", "test")

	m.sw.Start(t, m.client(t, "operator.mgmt1"))
	node1NC, node3NC := connect("node.node1", "serve"), connect("node.node3", "serve")
	stNC, wNC := connect("steward.mgmt1", "steward"), connect("warden.hv1", "warden")
	revNC := connect("reviewer.node1", "reviewer")
	st, err := gitops.NewSteward(gitops.StewardConfig{Host: "mgmt1", KeyFile: file("mgmt1.ed25519"), TrustedKeysFile: file("trusted.yaml"), RepoDir: repo, SeenFile: file("seen-steward")}, stNC, nil)
	must(err)
	start(st.Run)
	rev, err := gitops.NewReviewer("node1", "hv1", gitops.ReviewConfig{KeyFile: file("reviewer.node1.ed25519"), TrustedKeysFile: file("trusted.yaml"), PrimaryURL: llm.URL, PrimaryModel: "test-model", SeenFile: file("seen-review")}, revNC, nil)
	must(err)
	start(rev.Run)
	guard, err := envelope.NewGuard("converge", file("seen-converge"), trust)
	must(err)
	local := file("app.conf")
	units := &countUnits{}
	conv := gitops.NewConverger("node3", gitops.PullConfig{Enabled: true, IntervalSec: 3600, GateHost: "mgmt1",
		ManagedFiles: []gitops.ManagedFile{{RepoPath: "hosts/node3/app.conf", LocalPath: local}}}, node3NC, signer("node3", envelope.Node), guard,
		exectest.Start(t, executor.Config{Host: "node3", Hypervisor: "hv2", BudgetFile: file("budgets-node3"), CooldownSec: 1,
			AllowFiles: []executor.FilePolicy{{LocalPath: local, RepoPath: "hosts/node3/app.conf", RestartUnit: "app.service"}}}, connect("executor.node3", "execd"), units, trust))
	guest := &oneGuest{}
	wd, err := warden.New(warden.Config{Host: "hv1", KeyFile: file("hv1.ed25519"), TrustedKeysFile: file("trusted.yaml"), SeenFile: file("seen-warden"), BudgetFile: file("budgets-warden"),
		MetricsFile: file("warden.prom"), RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1, PollIntervalSec: 3600}, wNC, nil, guest)
	must(err)
	start(wd.Run)

	// The observer records everything that is sent.
	obs, _, err := m.raw(t, "observer.test.lan", time.Hour)
	must(err)
	var mu sync.Mutex
	var tape []*nats.Msg
	_, err = obs.Subscribe("mesh.>", func(msg *nats.Msg) {
		if msg.Header.Get(envelope.Header) != "" {
			mu.Lock()
			tape = append(tape, msg)
			mu.Unlock()
		}
	})
	must(err)
	recorded := func(typ string) (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, msg := range tape {
			var e envelope.Envelope
			if json.Unmarshal([]byte(msg.Header.Get(envelope.Header)), &e) == nil && e.Type == typ {
				n++
			}
		}
		return n
	}
	must(obs.Flush())
	for _, c := range []*nervous.Client{node1NC, node3NC, stNC, wNC, revNC} {
		must(c.Conn().Flush())
	}
	time.Sleep(time.Second) // interest has to reach all three brokers

	content := func() string { b, _ := os.ReadFile(local); return string(b) }
	// Pull and answer. The converger pulls once when it starts.
	start(conv.Run)
	eventually(t, "first state", func() bool { return content() == "MODE=old\n" })
	time.Sleep(1100 * time.Millisecond) // the executor wants a second between two changes of a file

	// Proposal, review, verdict, commit, result and push.
	diff, err := gitops.BuildUnifiedDiff("hosts/node3/app.conf", "MODE=old\n", "MODE=new\n")
	must(err)
	p := gitops.Proposal{ProposalID: protocol.NewIncidentID(), IncidentID: protocol.NewIncidentID(), Host: "node3", Hypervisor: "hv2",
		Files: []string{"hosts/node3/app.conf"}, Diff: diff, BaseSHA256: map[string]string{"hosts/node3/app.conf": gitops.ContentHash("MODE=old\n")}, SymptomSummary: "test", Timestamp: time.Now().UTC()}
	key, err := gitops.LoadPrivateKey(file("node3.ed25519"))
	must(err)
	p.ProposerSig = gitops.SignCanonical(key, p.CanonicalBytes())
	must(signer("node3", envelope.Node).Publish(node3NC.Conn(), envelope.Proposal, gitops.SubmitSubject("node3"), p))
	eventually(t, "approved change on the host", func() bool { return content() == "MODE=new\n" })
	if n := units.restarts.Load(); n != 2 {
		t.Fatalf("%d restarts for two changes", n)
	}
	if log := git("log", "-1", "--format=%B"); !strings.Contains(log, "Proposal-Digest: "+p.Digest()) {
		t.Fatal(log)
	}

	// Snapshot request, grant and confirmation. The wait shows that the timer was disarmed.
	req := warden.SnapshotRequest{RequestID: "r1", IncidentID: protocol.NewIncidentID(), Host: "node1", Hypervisor: "hv1", Instance: "node1", RollbackAfterSec: 4, Timestamp: time.Now().UTC()}
	grants := make(chan warden.SnapshotGrant, 1)
	answers, err := envelope.NewGuard("test", "", trust)
	must(err)
	_, err = node1NC.SubscribeAll(warden.SnapshotGrantSubject("hv1", "r1"), func(msg *nats.Msg) {
		if g, _, err := envelope.Receive[warden.SnapshotGrant](answers, envelope.SnapshotGrant, msg); err == nil {
			grants <- g
		}
	})
	must(err)
	must(node1NC.Conn().Flush())
	time.Sleep(300 * time.Millisecond)
	node1 := signer("node1", envelope.Node)
	must(node1.Publish(node1NC.Conn(), envelope.SnapshotRequest, warden.SnapshotRequestSubject("node1"), req))
	select {
	case g := <-grants:
		if !g.Approved {
			t.Fatal(g.Reason)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no grant")
	}
	must(node1.Publish(node1NC.Conn(), envelope.BootVerified, warden.BootVerifiedSubject("node1"), warden.BootVerified{RequestID: "r1", Host: "node1", Hypervisor: "hv1", Instance: "node1", Healthy: true, Timestamp: time.Now().UTC()}))
	select {
	case g := <-grants:
		if g.State != warden.Confirming {
			t.Fatalf("answer to the report: %+v", g)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer to the report")
	}
	must(node1NC.PublishHeartbeat(protocol.Heartbeat{Host: "node1", Healthy: true}))
	time.Sleep(4500 * time.Millisecond)
	if b, _ := os.ReadFile(file("warden.prom")); !strings.Contains(string(b), "rhizod_warden_armed_rollbacks 0") {
		t.Fatal("the heartbeat of the guest has not closed the recovery")
	}
	if got := guest.all(); got != "snapshot:node1" {
		t.Fatalf("hypervisor did %q", got)
	}

	types := []string{envelope.SnapshotRequest, envelope.SnapshotGrant, envelope.BootVerified, envelope.Proposal, envelope.Review, envelope.Verdict, envelope.Result, envelope.Pull}
	sent := map[string]int{envelope.SnapshotGrant: 2} // the grant, and the answer to the report
	for _, typ := range types {
		sent[typ] = max(sent[typ], 1)
		eventually(t, typ+" recorded", func() bool { return recorded(typ) == sent[typ] })
	}

	// The attack: every recorded message again, as it was and with the envelope removed, each from its own identity.
	thief := map[string]*nats.Conn{}
	for _, id := range []string{"node.node1", "node.node3", "steward.mgmt1", "warden.hv1", "reviewer.node1"} {
		c, _, err := m.raw(t, id+"."+dom, time.Hour)
		must(err)
		thief[id] = c
	}
	head := git("rev-parse", "HEAD")
	must(os.WriteFile(local, []byte("LOCAL=1\n"), 0o600)) // a state that is accepted would replace this
	mu.Lock()
	copies := append([]*nats.Msg(nil), tape...)
	mu.Unlock()
	for _, msg := range copies {
		var e envelope.Envelope
		must(json.Unmarshal([]byte(msg.Header.Get(envelope.Header)), &e))
		hdr := nats.Header{envelope.Header: []string{msg.Header.Get(envelope.Header)}}
		must(thief[e.Role+"."+e.From].PublishMsg(&nats.Msg{Subject: msg.Subject, Data: msg.Data, Header: hdr}))
		must(thief[e.Role+"."+e.From].PublishMsg(&nats.Msg{Subject: msg.Subject, Data: msg.Data}))
	}
	for _, c := range thief {
		must(c.Flush())
	}
	for _, want := range []string{`reason="replay"} 2`, `reason="unsigned"} 2`} { // request and confirmation
		eventually(t, "warden: "+want, func() bool {
			b, _ := os.ReadFile(file("warden.prom"))
			return strings.Contains(string(b), want)
		})
	}
	eventually(t, "reviewer and converger refused", func() bool {
		s := envelope.Metrics(rev.Guard(), guard)
		return strings.Contains(s, `{receiver="review",reason="replay"} 1`) && strings.Contains(s, `{receiver="review",reason="unsigned"} 1`) &&
			strings.Contains(s, `{receiver="converge",reason="replay"} 1`) && strings.Contains(s, `{receiver="converge",reason="unsigned"} 1`)
	})
	eventually(t, "steward refused", func() bool {
		s := envelope.Metrics(st.Guard())
		return strings.Contains(s, `reason="replay"} 3`) && strings.Contains(s, `reason="unsigned"} 3`) // proposal, verdict, pull
	})
	time.Sleep(time.Second)
	if got := guest.all(); got != "snapshot:node1" {
		t.Errorf("hypervisor did %q after the replay", got)
	}
	if git("rev-parse", "HEAD") != head {
		t.Error("the replay made a commit")
	}
	if content() != "LOCAL=1\n" {
		t.Errorf("the replay changed the file to %q", content())
	}
	for _, typ := range []string{envelope.SnapshotGrant, envelope.Verdict} {
		if n := recorded(typ); n != 2*sent[typ] { // the original and the thief's copy
			t.Errorf("%s: %d recorded, an answer was given to a replay", typ, n)
		}
	}
	fmt.Fprintln(os.Stderr, "replayed", len(copies), "messages, each with and without its envelope")
}
