package gitops

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

const dbConf = "hosts/node1/db.conf"

// coSign does what a reviewer does with an approval.
func coSign(t *testing.T, v *PeerVerdict, key ed25519.PrivateKey, req ReviewRequest) {
	t.Helper()
	changes, err := req.changes(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	v.PeerApprovals, v.UndoApprovals = map[string]envelope.PeerApproval{}, map[string]envelope.PeerApproval{}
	for _, c := range changes {
		a, u, err := envelope.NewSigner(v.ReviewerHost, envelope.Reviewer, key).ApproveChangePeer(req.Proposal.Host, c.path, req.BaseCommit, []byte(c.before), []byte(c.after))
		if err != nil {
			t.Fatal(err)
		}
		v.PeerApprovals[c.path], v.UndoApprovals[c.path] = a, u
	}
	v.PeerSig = SignCanonical(key, v.CanonicalBytes())
}

// flow is a Steward on mgmt1, a reviewer on node3 and the node of node1 with an executor that wants a co-signature.
type flow struct {
	dir, repo, local, trustFile string
	keys                        map[string]ed25519.PrivateKey
	files                       map[string]string // of the keys
	trust                       *TrustStore
	nc                          map[string]*nervous.Client // by role
	steward                     *Steward
	reviewer                    *Reviewer
	conv                        *Converger
	asked                       atomic.Int32 // calls of the model
	hold                        chan struct{}
	results                     chan ProposalResult
}

func newFlow(t *testing.T, sc StewardConfig, rc ReviewConfig) *flow {
	t.Helper()
	f := &flow{dir: t.TempDir(), keys: map[string]ed25519.PrivateKey{}, files: map[string]string{}, nc: map[string]*nervous.Client{}, results: make(chan ProposalResult, 99)}
	f.repo, f.local, f.trustFile = initTestRepo(t, f.dir), filepath.Join(f.dir, "db.conf"), filepath.Join(f.dir, "trusted.yaml")
	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "mgmt1", "node1", "node3"})
	t.Cleanup(stop)
	var hosts []TrustedHost
	for _, h := range []TrustedHost{{Host: "node1", Hypervisor: "hv1", Roles: []string{envelope.Node}}, {Host: "node3", Hypervisor: "hv2", Roles: []string{envelope.Reviewer}},
		{Host: "mgmt1", Hypervisor: "hv2", Roles: []string{envelope.Steward}}} {
		var err error
		f.files[h.Host] = filepath.Join(f.dir, h.Host+".key")
		if h.PubKeyB64, err = GenerateKeypair(f.files[h.Host]); err != nil {
			t.Fatal(err)
		}
		if f.keys[h.Host], err = LoadPrivateKey(f.files[h.Host]); err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, h)
	}
	td, _ := yaml.Marshal(map[string]any{"hosts": hosts})
	err := os.WriteFile(f.trustFile, td, 0o600)
	if err == nil {
		f.trust, err = LoadTrustStore(f.trustFile)
	}
	if err != nil {
		t.Fatal(err)
	}
	sw := controltest.New(t)
	for role, h := range map[string]string{"steward": "mgmt1", "reviewer": "node3", "serve": "node1", "execd": "node1"} {
		nc, err := nervous.Connect(nervous.Config{Gate: authority.New(role, authority.Enforce), URL: url, CAFile: ca, CertFile: certs[h][0], KeyFile: certs[h][1], Name: role, Control: sw.Host()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		f.nc[role] = nc
	}
	sw.Start(t, f.nc["steward"])
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.asked.Add(1)
		if f.hold != nil {
			<-f.hold
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"decision\":\"APPROVE\",\"critique\":\"x\"}"}}]}`))
	}))
	t.Cleanup(llm.Close)
	t.Setenv("OPENROUTER_API_KEY", "test")
	sc.Host, sc.KeyFile, sc.TrustedKeysFile, sc.RepoDir, sc.SeenFile = "mgmt1", f.files["mgmt1"], f.trustFile, f.repo, filepath.Join(f.dir, "steward", "seen")
	rc.KeyFile, rc.TrustedKeysFile, rc.PrimaryURL, rc.PrimaryModel, rc.SeenFile = f.files["node3"], f.trustFile, llm.URL, "test-model", filepath.Join(f.dir, "review", "seen")
	for _, d := range []string{sc.SeenFile, rc.SeenFile} {
		if err := os.MkdirAll(filepath.Dir(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if f.steward, err = NewSteward(sc, f.nc["steward"], nil); err != nil {
		t.Fatal(err)
	}
	if f.reviewer, err = NewReviewer("node3", "hv2", rc, f.nc["reviewer"], nil); err != nil {
		t.Fatal(err)
	}
	guard, err := envelope.NewGuard("converge", filepath.Join(f.dir, "seen-converge"), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	f.conv = NewConverger("node1", PullConfig{Enabled: true, IntervalSec: 3600, GateHost: "mgmt1", ManagedFiles: []ManagedFile{{RepoPath: dbConf, LocalPath: f.local}}},
		f.nc["serve"], envelope.NewSigner("node1", envelope.Node, f.keys["node1"]), guard,
		exectest.Start(t, executor.Config{Host: "node1", Hypervisor: "hv1", BudgetFile: filepath.Join(f.dir, "budgets.json"), CooldownSec: 1, MaxPerHour: 99, RequirePeerApproval: true,
			AllowFiles: []executor.FilePolicy{{LocalPath: f.local, RepoPath: dbConf, RestartUnit: "db.service"}}}, f.nc["execd"], &fakeSys{}, f.trust))
	results, err := envelope.NewGuard("results", "", f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.nc["serve"].SubscribeAll("mesh.proposals.result.>", func(m *nats.Msg) {
		if r, _, err := envelope.Receive[ProposalResult](results, envelope.Result, m); err == nil {
			f.results <- r
		}
	}); err != nil {
		t.Fatal(err)
	}
	_ = f.nc["serve"].Conn().Flush()
	return f
}

// run starts the Steward and the reviewer until the test ends or stop is called.
func (f *flow) run(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	for _, run := range []func(context.Context) error{f.steward.Run, f.reviewer.Run} {
		go func() { _ = run(ctx); done <- struct{}{} }()
	}
	time.Sleep(200 * time.Millisecond)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

func (f *flow) proposal(t *testing.T, before, after string) Proposal {
	t.Helper()
	diff, err := BuildUnifiedDiff(dbConf, before, after)
	if err != nil {
		t.Fatal(err)
	}
	return f.signed(Proposal{ProposalID: protocol.NewIncidentID(), IncidentID: "i", Host: "node1", Hypervisor: "hv1", Files: []string{dbConf}, Diff: diff,
		BaseSHA256: map[string]string{dbConf: ContentHash(before)}, SymptomSummary: "test", Timestamp: time.Now().UTC()})
}

func (f *flow) signed(p Proposal) Proposal {
	p.ProposerSig = SignCanonical(f.keys["node1"], p.CanonicalBytes())
	return p
}

func (f *flow) send(t *testing.T, typ string, v any) {
	t.Helper()
	if err := envelope.NewSigner("node1", envelope.Node, f.keys["node1"]).Publish(f.nc["serve"].Conn(), typ, SubmitSubject("node1"), v); err != nil {
		t.Fatal(err)
	}
}

func (f *flow) result(t *testing.T, status string) ProposalResult {
	t.Helper()
	select {
	case r := <-f.results:
		if r.Status != status {
			t.Fatalf("%s (%s), want %s", r.Status, r.Reason, status)
		}
		return r
	case <-time.After(15 * time.Second):
		t.Fatalf("no result, want %s", status)
	}
	return ProposalResult{}
}

// converge pulls the state and gives what is in the file then.
func (f *flow) converge(t *testing.T) (string, error) {
	t.Helper()
	time.Sleep(1100 * time.Millisecond) // the executor wants a second between two changes of a file
	_, _, err := f.conv.ConvergeOnce(context.Background())
	b, _ := os.ReadFile(f.local)
	return string(b), err
}

func (f *flow) edit(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(f.local, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A change goes through the review to the host, does not help, and goes back, with an executor that takes only co-signed
// content. Before, nobody had signed the content from before, and the host kept the bad one.
func TestUndoWithPeerApproval(t *testing.T) {
	f := newFlow(t, StewardConfig{}, ReviewConfig{})
	stop := f.run(t)
	const old, bad = "BROKEN_FLAG=1\n", "WORSE=1\n"
	f.edit(t, "DRIFT=1\n")
	if got, err := f.converge(t); err == nil || !strings.Contains(err.Error(), "peer_unsigned") || got != "DRIFT=1\n" {
		t.Fatalf("content that nobody has reviewed: %q %v", got, err)
	}
	f.edit(t, old)
	p := f.proposal(t, old, bad)
	f.send(t, envelope.Proposal, p)
	f.result(t, "merged")
	if got, err := f.converge(t); err != nil || got != bad {
		t.Fatalf("after the merge: %q %v", got, err)
	}

	// Somebody edits the file after a restart of the Steward.
	stop()
	st, err := NewSteward(f.steward.cfg, f.nc["steward"], nil)
	if err != nil {
		t.Fatal(err)
	}
	f.steward = st
	f.run(t)
	f.edit(t, "DRIFT=2\n")
	if got, err := f.converge(t); err != nil || got != bad {
		t.Fatalf("drift: %q %v", got, err)
	}

	forward, err := f.steward.BuildHostState("node1")
	if err != nil {
		t.Fatal(err)
	}
	f.send(t, envelope.Undo, Undo{ProposalID: p.ProposalID, IncidentID: p.IncidentID, Host: "node1"})
	if r := f.result(t, "undone"); strings.Contains(r.Reason, "no reviewer") {
		t.Fatal(r.Reason)
	}
	if got, err := f.converge(t); err != nil || got != old {
		t.Fatalf("after the undo: %q %v", got, err)
	}
	// The bad content is still approved by both, but it was taken back. A Steward that sends it with a new word fails.
	a, err := f.steward.sign.ApproveFile("node1", dbConf, forward.Approvals[dbConf].Commit, []byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	a.Peer = forward.Approvals[dbConf].Peer
	forward.Approvals[dbConf], forward.Timestamp = a, time.Now().UTC()
	time.Sleep(1100 * time.Millisecond)
	if _, err := f.conv.applyState(context.Background(), forward); err == nil || !strings.Contains(err.Error(), "peer_older") {
		t.Fatalf("what was taken back: %v", err)
	}
	f.edit(t, "DRIFT=3\n")
	if got, err := f.converge(t); err != nil || got != old {
		t.Fatalf("drift after the undo: %q %v", got, err)
	}
}

// The reviewer signs only what it has worked out itself, from a base that the proposer has signed for.
func TestReviewerSignsOnlyWhatItReviewed(t *testing.T) {
	f := newFlow(t, StewardConfig{}, ReviewConfig{})
	const old, good = "BROKEN_FLAG=1\n", "GOOD=1\n"
	p := f.proposal(t, old, good)
	req, err := f.steward.reviewRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := make(chan PeerVerdict, 9)
	if _, err := f.nc["steward"].SubscribeAll(VerdictSubject("node3"), func(m *nats.Msg) {
		g, _ := envelope.NewGuard("t", "", f.trust)
		if v, _, err := envelope.Receive[PeerVerdict](g, envelope.Verdict, m); err == nil {
			verdicts <- v
		} else {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	_ = f.nc["steward"].Conn().Flush()
	review := func(edit func(*ReviewRequest)) PeerVerdict {
		t.Helper()
		r := req
		r.Base = map[string]string{dbConf: old}
		edit(&r)
		r.Proposal = f.signed(r.Proposal)
		r.GateSig = SignCanonical(f.keys["mgmt1"], r.CanonicalBytes()) // the Steward itself may be the one that lies
		f.reviewer.HandleRequest(context.Background(), r)
		select {
		case v := <-verdicts:
			return v
		case <-time.After(5 * time.Second):
			t.Fatal("no verdict")
		}
		return PeerVerdict{}
	}
	v := review(func(*ReviewRequest) {})
	a, u := v.PeerApprovals[dbConf], v.UndoApprovals[dbConf]
	if v.Decision != "APPROVE" || a.SHA256 != ContentHash(good) || u.SHA256 != ContentHash(old) || a.Commit != req.BaseCommit || len(v.PeerApprovals) != 1 || len(v.UndoApprovals) != 1 {
		t.Fatalf("%+v", v)
	}
	asked := f.asked.Load()
	replace := func(r *ReviewRequest, a, b string) { r.Proposal.Diff = strings.ReplaceAll(r.Proposal.Diff, a, b) }
	const app, network = "hosts/node3/app.conf", "shared/network.yml"
	for name, c := range map[string]struct {
		edit func(*ReviewRequest)
		why  string
	}{
		"another base": {func(r *ReviewRequest) { r.Base[dbConf] = "EVIL=1\n" + old }, "not the same"},
		"a diff that is not of the base": {func(r *ReviewRequest) {
			r.Base[dbConf], r.Proposal.BaseSHA256 = "OTHER=1\n", map[string]string{dbConf: ContentHash("OTHER=1\n")}
		}, "does not fit"},
		"no base":                {func(r *ReviewRequest) { r.Base = nil }, "belong together"},
		"a file more":            {func(r *ReviewRequest) { r.Base["hosts/node1/x"] = "x" }, "belong together"},
		"no hash of the node":    {func(r *ReviewRequest) { r.Proposal.BaseSHA256 = nil }, "belong together"},
		"no base commit":         {func(r *ReviewRequest) { r.BaseCommit = "" }, "no base commit"},
		"a file not in the list": {func(r *ReviewRequest) { r.Proposal.Files = []string{"hosts/node1/other"} }, "undeclared"},
		"another host": {func(r *ReviewRequest) {
			replace(r, dbConf, app)
			r.Proposal.Files, r.Base, r.Proposal.BaseSHA256 = []string{app}, map[string]string{app: old}, map[string]string{app: ContentHash(old)}
		}, "scope"},
		"no host": {func(r *ReviewRequest) {
			replace(r, dbConf, network)
			r.Proposal.Files, r.Base, r.Proposal.BaseSHA256 = []string{network}, map[string]string{network: old}, map[string]string{network: ContentHash(old)}
		}, "scope"},
		"old":          {func(r *ReviewRequest) { r.Proposal.Timestamp = time.Now().Add(-MaxProposalAge - time.Second) }, "too old"},
		"from later":   {func(r *ReviewRequest) { r.Proposal.Timestamp = time.Now().Add(time.Minute) }, "future"},
		"other header": {func(r *ReviewRequest) { replace(r, "--- a/", "--- x/") }, "header"},
	} {
		if v := review(c.edit); v.Decision != "REJECT" || !strings.Contains(v.Critique, c.why) || len(v.PeerApprovals)+len(v.UndoApprovals) != 0 {
			t.Errorf("%s: %s %q", name, v.Decision, v.Critique)
		}
	}
	if n := f.asked.Load(); n != asked {
		t.Errorf("the model was asked %d times about them", n-asked)
	}
	// The hypervisor is the one from the trust file, not the one that the node says.
	other := req
	other.Proposal.Hypervisor = "hv9"
	other.Proposal = f.signed(other.Proposal)
	other.GateSig = SignCanonical(f.keys["mgmt1"], other.CanonicalBytes())
	f.reviewer.HandleRequest(context.Background(), other)
	select {
	case v := <-verdicts:
		t.Errorf("wrong hypervisor: %+v", v)
	case <-time.After(300 * time.Millisecond):
	}
}

// The Steward commits only with co-signatures for exactly its own result, and against the commit of the review.
func TestCommitNeedsTheReviewedBase(t *testing.T) {
	f := newFlow(t, StewardConfig{}, ReviewConfig{})
	const old, good = "BROKEN_FLAG=1\n", "GOOD=1\n"
	ctx := context.Background()
	req, err := f.steward.reviewRequest(f.proposal(t, old, good))
	if err != nil {
		t.Fatal(err)
	}
	if head, _ := f.steward.git("rev-parse", "HEAD"); req.BaseCommit == "" || req.BaseCommit != strings.TrimSpace(head) {
		t.Fatalf("base commit %q", req.BaseCommit)
	}
	verdict := func(req ReviewRequest) PeerVerdict {
		v := PeerVerdict{ProposalID: req.Proposal.ProposalID, ProposalDigest: req.Proposal.Digest(), ReviewerHost: "node3", ReviewerHypervisor: "hv2", Decision: "APPROVE"}
		coSign(t, &v, f.keys["node3"], req)
		return v
	}
	refused := func(name, why string, req ReviewRequest, v PeerVerdict) {
		t.Helper()
		if _, err := f.steward.applyAndCommit(ctx, req, v); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	none := req
	none.BaseCommit = ""
	refused("no base commit", "no base commit", none, verdict(req))
	other, err := f.steward.reviewRequest(f.proposal(t, old, "OTHER=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	refused("co-signature of another content", "co-signature", req, verdict(other))
	v := verdict(req)
	v.PeerApprovals = nil
	refused("no co-signature", "co-signature", req, v)
	v = verdict(req)
	v.UndoApprovals = nil
	refused("no way back", "taking back", req, v)
	v = verdict(req)
	v.UndoApprovals = verdict(other).UndoApprovals
	refused("way back of another change", "do not belong", req, v)
	past := req
	past.BaseCommit = strings.Repeat("0", 40)
	refused("signed for another commit", "do not belong", req, verdict(past))

	// Another file changes between the review and the commit. The patch would still fit.
	if err := os.WriteFile(filepath.Join(f.repo, "hosts/node3/app.conf"), []byte("MODE=new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", f.repo, "commit", "-qam", "somebody").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	refused("stale base", "", req, verdict(req))
	if b, _ := os.ReadFile(filepath.Join(f.repo, dbConf)); string(b) != old {
		t.Fatalf("committed %q", b)
	}
	if req, err = f.steward.reviewRequest(req.Proposal); err != nil {
		t.Fatal(err)
	}
	if _, err := f.steward.applyAndCommit(ctx, req, verdict(req)); err != nil {
		t.Fatal(err)
	}
}

// Git reads more forms of a diff than ours. All of them are refused, by both.
func TestOnlyPlainDiffs(t *testing.T) {
	f := newFlow(t, StewardConfig{}, ReviewConfig{})
	const body = "@@ -1 +1 @@\n-BROKEN_FLAG=1\n+X=1\n"
	const good = "--- a/" + dbConf + "\n+++ b/" + dbConf + "\n" + body
	const network = "shared/network.yml"
	if _, err := f.steward.touched(good); err != nil {
		t.Fatal(err)
	}
	for name, diff := range map[string]string{
		"empty":                   "",
		"quoted name":             good + "--- \"a/" + network + "\"\n+++ \"b/" + network + "\"\n" + body,
		"quoted with escapes":     "--- \"a/hosts/node1/\\144b.conf\"\n+++ \"b/hosts/node1/\\144b.conf\"\n" + body,
		"other prefix":            good + "--- x/" + network + "\n+++ y/" + network + "\n" + body,
		"no prefix":               good + "--- " + network + "\n+++ " + network + "\n" + body,
		"prefixes swapped":        good + "--- b/" + network + "\n+++ a/" + network + "\n" + body,
		"two names":               "--- a/" + dbConf + "\n+++ b/" + network + "\n" + body,
		"rename":                  "diff --git a/" + dbConf + " b/" + network + "\nsimilarity index 100%\nrename from " + dbConf + "\nrename to " + network + "\n",
		"copy":                    good + "diff --git a/" + dbConf + " b/" + network + "\nsimilarity index 100%\ncopy from " + dbConf + "\ncopy to " + network + "\n",
		"mode":                    "diff --git a/" + dbConf + " b/" + dbConf + "\nold mode 100644\nnew mode 100755\n",
		"mode and content":        "diff --git a/" + dbConf + " b/" + dbConf + "\nold mode 100644\nnew mode 100755\n" + good,
		"git header":              "diff --git a/" + dbConf + " b/" + dbConf + "\n" + good,
		"symlink":                 "diff --git a/hosts/node1/l b/hosts/node1/l\nnew file mode 120000\n--- /dev/null\n+++ b/hosts/node1/l\n@@ -0,0 +1 @@\n+/etc/shadow\n\\ No newline at end of file\n",
		"new file":                "--- /dev/null\n+++ b/hosts/node1/new\n@@ -0,0 +1 @@\n+x\n",
		"deleted file":            "--- a/" + dbConf + "\n+++ /dev/null\n@@ -1 +0,0 @@\n-BROKEN_FLAG=1\n",
		"binary":                  "diff --git a/" + dbConf + " b/" + dbConf + "\nindex 1..2 100644\nGIT binary patch\nliteral 1\nIcmZPo000310RR91\n\n",
		"binary, short":           "Binary files a/" + dbConf + " and b/" + dbConf + " differ\n",
		"time behind the name":    "--- a/" + dbConf + "\t2026-01-01\n+++ b/" + dbConf + "\t2026-01-01\n" + body,
		"space behind the name":   "--- a/" + dbConf + " \n+++ b/" + dbConf + " \n" + body,
		"carriage return":         "--- a/" + dbConf + "\r\n+++ b/" + dbConf + "\r\n" + body,
		"up":                      "--- a/hosts/node1/../../" + network + "\n+++ b/hosts/node1/../../" + network + "\n" + body,
		"double slash":            "--- a/hosts/node1//db.conf\n+++ b/hosts/node1//db.conf\n" + body,
		"absolute":                "--- a//etc/passwd\n+++ b//etc/passwd\n" + body,
		"twice":                   good + good,
		"no hunk":                 "--- a/" + dbConf + "\n+++ b/" + dbConf + "\n",
		"text in between":         good + "ignored by git\n" + good,
		"hunk without its length": strings.Replace(good, "@@ -1 +1 @@", "@@ -1 +1", 1),
		"too many lines":          good + "+Y=1\n",
		"cut off":                 strings.TrimSuffix(good, "+X=1\n"),
		"no last end of line":     strings.TrimSuffix(good, "\n"),
	} {
		if files, err := ParseDiffFiles(diff); err == nil {
			t.Errorf("%s: read as %q", name, files)
		}
		p := f.proposal(t, "BROKEN_FLAG=1\n", "X=1\n")
		p.Diff = diff
		if err := f.steward.validateProposal(f.signed(p)); err == nil {
			t.Errorf("%s: taken by the Steward", name)
		}
	}
	// And the files have to be there as plain files.
	if err := os.Symlink("db.conf", filepath.Join(f.repo, "hosts/node1/link")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", f.repo, "add", ".").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	if out, err := exec.Command("git", "-C", f.repo, "commit", "-qm", "link").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	for name, content := range map[string]string{"link": "db.conf", "missing": ""} {
		diff, err := BuildUnifiedDiff("hosts/node1/"+name, content, "x\n")
		if err != nil {
			t.Fatal(err)
		}
		p := f.proposal(t, "a\n", "b\n")
		p.Diff, p.Files, p.BaseSHA256 = diff, []string{"hosts/node1/" + name}, map[string]string{"hosts/node1/" + name: ContentHash(content)}
		if _, err := f.steward.reviewRequest(f.signed(p)); err == nil || !strings.Contains(err.Error(), "no regular file") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestApplyIsExact(t *testing.T) {
	const old = "a\nb\nc\nd\n"
	head := "--- a/f\n+++ b/f\n"
	for diff, want := range map[string]string{
		"@@ -2 +2 @@\n-b\n+x\n":                               "a\nx\nc\nd\n",
		"@@ -4,0 +5 @@\n+e\n":                                 "a\nb\nc\nd\ne\n",
		"@@ -0,0 +1 @@\n+e\n":                                 "e\na\nb\nc\nd\n",
		"@@ -1,2 +1 @@\n-a\n b\n@@ -4 +3 @@\n-d\n+x\n":        "b\nc\nx\n",
		"@@ -4 +4 @@\n-d\n+d\n\\ No newline at end of file\n": "a\nb\nc\nd",
		"@@ -1 +1 @@\n-b\n+x\n":                               "", // git finds b one line later
		"@@ -2 +1 @@\n-b\n+x\n":                               "",
		"@@ -9 +9 @@\n-b\n+x\n":                               "",
		"@@ -3 +3 @@\n-c\n+x\n@@ -1 +1 @@\n-a\n+y\n":          "",
		"@@ -2 +2 @@\n-b\n+x\n\\ No newline at end of file\n": "",
	} {
		files, _, err := parseDiff(head + diff)
		got := ""
		if err == nil {
			got, err = files[0].apply(old)
		}
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", diff, got, err)
		}
	}
}

// What a taken-over node can cost has an end: in the Steward, in the queue of the reviewer, and with OpenRouter.
func TestReviewLimits(t *testing.T) {
	f := newFlow(t, StewardConfig{MaxPerHour: 3}, ReviewConfig{MaxWaiting: 1, MaxCloudPerDay: 2})
	const old = "BROKEN_FLAG=1\n"
	f.hold = make(chan struct{})
	f.run(t)
	for i := range 3 {
		f.send(t, envelope.Proposal, f.proposal(t, old, fmt.Sprintf("X=%d\n", i)))
		time.Sleep(400 * time.Millisecond)
	}
	if n := f.asked.Load(); n != 1 || len(f.reviewer.queue) != 1 { // one at work, one waits, and one is left out
		t.Fatalf("%d calls at a time, %d waiting", n, len(f.reviewer.queue))
	}
	f.send(t, envelope.Proposal, f.proposal(t, old, "X=9\n"))
	if r := f.result(t, "rejected"); !strings.Contains(r.Reason, "budget") && !strings.Contains(r.Reason, "limit") {
		t.Fatal(r.Reason)
	}
	close(f.hold)
	f.result(t, "merged")
	f.result(t, "failed") // the first one has changed the base
	if err := f.steward.limit.Check(budget.Charge{Key: "hour/node3", Max: 1, Window: time.Hour}); err != nil {
		t.Fatalf("another host: %v", err)
	}
	// The third call of OpenRouter is not made. The count is on disk.
	f.reviewer.cloud = budget.Open(f.reviewer.cfg.BudgetFile)
	if d, why, _, _, _ := f.reviewer.evaluate(context.Background(), f.proposal(t, old, "X=5\n")); d != "REJECT" || f.asked.Load() != 2 {
		t.Fatalf("%s (%s), %d calls", d, why, f.asked.Load())
	}
}
