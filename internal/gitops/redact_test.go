package gitops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

const secret = "s3cr3t99"

// Listens to everything on a real broker while a host sends each kind of message with a secret in it.
func TestNoSecretLeavesByTheMesh(t *testing.T) {
	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "node1"})
	defer stop()
	nc, err := nervous.Connect(nervous.Config{Gate: authority.New("serve", authority.Enforce), URL: url, CAFile: ca,
		CertFile: certs["node1"][0], KeyFile: certs["node1"][1], Control: controltest.New(t).Host()})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	var mu sync.Mutex
	got := map[string]string{}
	if _, err := nc.SubscribeAll(">", func(m *nats.Msg) {
		mu.Lock()
		defer mu.Unlock()
		got[m.Subject] += string(m.Data)
	}); err != nil {
		t.Fatal(err)
	}
	_ = nc.Conn().Flush()

	leak := "failed: password=" + secret
	for name, err := range map[string]error{
		"audit":     nc.PublishAudit(protocol.AuditEvent{Host: "node1", Event: "t2_failed", Detail: leak}),
		"record":    nc.PublishRecord("node1", journal.Record{ID: "1", Op: "restart", Result: "error", Detail: leak, Time: time.Now()}),
		"symptom":   nc.PublishSymptom(protocol.Symptom{Host: "node1", Unit: "db.service", State: leak}),
		"heartbeat": nc.PublishHeartbeat(protocol.Heartbeat{Host: "node1", Units: map[string]string{"db.service": leak}}),
		"inhibit":   nc.SetInhibit(protocol.Inhibit{OwnerHost: "node1", Upstream: "db", Reason: leak, TTLSeconds: 60}),
		"recovered": nc.PublishRecovered(protocol.Recovered{OwnerHost: "node1", Upstream: leak}),
	} {
		if err != nil {
			t.Errorf("%s was not sent: %v", name, err) // a lost record would be worse than a masked one
		}
	}
	_ = nc.Conn().Flush()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	masked := 0
	for subject, data := range got {
		if strings.Contains(data, secret) {
			t.Errorf("secret on %s: %s", subject, data)
		}
		masked += strings.Count(data, "[REDACTED:SECRET]")
	}
	if masked < 6 {
		t.Errorf("only %d masked messages on %d subjects", masked, len(got))
	}
}

func TestProposalWithSecretIsNotSentAndNotTaken(t *testing.T) {
	dir := t.TempDir()
	repo := initTestRepo(t, dir)
	keys := map[string]string{}
	var hosts []TrustedHost
	for h, hv := range map[string]string{"node1": "hv1", "mgmt1": "hv2"} {
		keys[h] = filepath.Join(dir, h+".key")
		pub, _ := GenerateKeypair(keys[h])
		hosts = append(hosts, TrustedHost{Host: h, Hypervisor: hv, PubKeyB64: pub, Roles: []string{map[string]string{"node1": envelope.Node, "mgmt1": envelope.Steward}[h]}})
	}
	td, _ := yaml.Marshal(map[string]any{"hosts": hosts})
	trustFile := filepath.Join(dir, "trusted.yaml")
	if err := os.WriteFile(trustFile, td, 0o600); err != nil {
		t.Fatal(err)
	}
	trust, err := LoadTrustStore(trustFile)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := LoadPrivateKey(keys["node1"])
	diff, _ := BuildUnifiedDiff("hosts/node1/db.conf", "BROKEN_FLAG=1\n", "DB_PASSWORD="+secret+"\n")
	p := Proposal{ProposalID: "p", IncidentID: "i", Host: "node1", Hypervisor: "hv1", Files: []string{"hosts/node1/db.conf"}, Diff: diff, Timestamp: time.Now().UTC()}
	p.ProposerSig = SignCanonical(key, p.CanonicalBytes())

	if _, err := envelope.NewSigner("node1", envelope.Node, key).Seal(envelope.Proposal, SubmitSubject("node1"), p); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("sender: %v", err)
	}
	s := &Steward{cfg: StewardConfig{Host: "mgmt1", RepoDir: repo}, trust: trust}
	if err := s.validateProposal(p); err == nil || !strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), secret) {
		t.Fatalf("Steward: %v", err)
	}
	// The same change without a secret is fine.
	p.Diff, _ = BuildUnifiedDiff("hosts/node1/db.conf", "BROKEN_FLAG=1\n", "FIXED=1\n")
	p.ProposerSig = SignCanonical(key, p.CanonicalBytes())
	if err := s.validateProposal(p); err != nil {
		t.Fatal(err)
	}
}

func TestReviewerModelNeverSeesASecret(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	t.Setenv("OPENROUTER_API_KEY", "x")
	r := &Reviewer{host: "node3", gate: authority.New("reviewer", authority.Enforce), http: srv.Client(), cfg: ReviewConfig{PrimaryURL: srv.URL, PrimaryModel: "test-model", FallbackBaseURL: srv.URL}}
	decision, critique, _, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: "+token=" + secret})
	if decision != "REJECT" || calls != 0 || strings.Contains(critique, secret) {
		t.Fatalf("%s %q after %d calls", decision, critique, calls)
	}
}

// A node that is taken over holds the key of the node and can read the trust file. It must not become a second voice.
func TestNodeCannotVote(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "trusted.yaml")
	pub := map[string]string{}
	for _, k := range []string{"node", "reviewer"} {
		pub[k], _ = GenerateKeypair(filepath.Join(dir, k))
	}
	load := func(hosts ...TrustedHost) (*TrustStore, error) {
		data, _ := yaml.Marshal(map[string]any{"hosts": hosts})
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadTrustStore(file)
	}
	entry := func(key, hv string, roles ...string) TrustedHost {
		return TrustedHost{Host: "node1", Hypervisor: hv, PubKeyB64: pub[key], Roles: roles}
	}
	trust, err := load(entry("node", "hv1", envelope.Node), entry("reviewer", "hv1", envelope.Reviewer))
	if err != nil {
		t.Fatal(err)
	}
	v := PeerVerdict{ProposalID: "p", ReviewerHost: "node1", ReviewerHypervisor: "hv1", Decision: "APPROVE"}
	seal := func(key string) (*nats.Msg, string) {
		priv, err := LoadPrivateKey(filepath.Join(dir, key))
		if err != nil {
			t.Fatal(err)
		}
		sig := SignCanonical(priv, v.CanonicalBytes())
		m, err := envelope.NewSigner("node1", envelope.Reviewer, priv).Seal(envelope.Verdict, VerdictSubject("node1"), v)
		if err != nil {
			t.Fatal(err)
		}
		return m, sig
	}
	for key, want := range map[string]bool{"node": false, "reviewer": true} {
		guard, _ := envelope.NewGuard("t", "", trust)
		m, sig := seal(key)
		if _, _, err := envelope.Receive[PeerVerdict](guard, envelope.Verdict, m); (err == nil) != want {
			t.Errorf("envelope with the key of the %s: %v", key, err)
		}
		if _, ok := trust.VerifyHost("node1", envelope.Reviewer, v.CanonicalBytes(), sig); ok != want {
			t.Errorf("verdict with the key of the %s: %v", key, ok)
		}
	}
	for name, hosts := range map[string][]TrustedHost{
		"one key for both roles": {entry("node", "hv1", envelope.Node, envelope.Reviewer)},
		"the same key twice":     {entry("node", "hv1", envelope.Node), entry("node", "hv1", envelope.Reviewer)},
		"two keys for a role":    {entry("node", "hv1", envelope.Reviewer), entry("reviewer", "hv1", envelope.Reviewer)},
		"two hypervisors":        {entry("node", "hv1", envelope.Node), entry("reviewer", "hv2", envelope.Reviewer)},
	} {
		if _, err := load(hosts...); err == nil {
			t.Errorf("trust file accepted: %s", name)
		}
	}
}

// The facts come from the settings of the reviewer, only for files of the proposer, and go to the instructions.
func TestReviewerFacts(t *testing.T) {
	var system, user string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Messages []struct{ Content string } }
		_ = json.NewDecoder(r.Body).Decode(&req)
		system, user = req.Messages[0].Content, req.Messages[1].Content
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"decision\":\"APPROVE\",\"critique\":\"x\"}"}}]}`))
	}))
	defer srv.Close()
	t.Setenv("OPENROUTER_API_KEY", "x")
	r := &Reviewer{host: "hv1", gate: authority.New("reviewer", authority.Enforce), http: srv.Client(), cloud: budget.Open(filepath.Join(t.TempDir(), "cloud")), cfg: ReviewConfig{PrimaryURL: srv.URL, PrimaryModel: "test-model", MaxCloudPerDay: 20,
		Files: map[string]string{"hosts/node1/db.conf": "db.service", "hosts/other/x.conf": "x.service"}}}
	for _, c := range []struct {
		host, file, symptom string
		known               bool
	}{
		{"node1", "hosts/node1/db.conf", "Symptom: db.service does not", true},
		{"node1", "hosts/node1/new.conf", "Symptom: A service", false},
		{"node1", "hosts/other/x.conf", "Symptom: A service", false},
		{"node3", "hosts/node1/db.conf", "Symptom: A service", false},
	} {
		diff, err := BuildUnifiedDiff(c.file, "a\n", "b\n")
		if err != nil {
			t.Fatal(err)
		}
		p := Proposal{Host: c.host, Files: []string{c.file, "INVENTED name"}, SymptomSummary: "INVENTED reason", Diff: diff}
		if d, why, _, _, _ := r.evaluate(context.Background(), p); d != "APPROVE" {
			t.Fatal(d, why)
		}
		if known := strings.Contains(system, "\n- "+c.file+" is the settings file of db.service"); known != c.known || strings.Contains(system, "Facts from") != c.known ||
			!strings.Contains(user, c.symptom) || strings.Contains(system+user, "INVENTED") {
			t.Errorf("%s %s:\n%s\n%s", c.host, c.file, system, user)
		}
	}
	good := "--- a/hosts/node1/db.conf\n+++ b/hosts/node1/db.conf\n@@ -1 +1 @@"
	if d, _, _, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: good + " INVENTED\n-a\n+b\n\\ No newline at end of file\n"}); d != "APPROVE" || strings.Contains(user, "INVENTED") {
		t.Error("the title of a hunk", d, user)
	}
	// Every diff that a node makes has to pass.
	long := strings.Repeat("x\n", 9)
	for _, c := range [][2]string{{"a\n", "a\nb\n"}, {"a\n", ""}, {"", "a\n"}, {"a", "b"}, {"a\n", "a"}, {"\na\n\n", "\n\nb\n"}, {"-- a\n", "++ b\n"}, {long + "a\n" + long + "a\n", "b\n" + long + "a\n" + long + "b"}} {
		diff, err := BuildUnifiedDiff("hosts/node1/db.conf", c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		two := diff + strings.ReplaceAll(diff, "db.conf", "b.conf")
		if files, got, err := parseDiff(diff); err != nil || got != diff {
			t.Errorf("%q: %v %q", diff, err, got)
		} else if after, err := files[0].apply(c[0]); err != nil || after != c[1] {
			t.Errorf("%q makes %q of %q: %v", diff, after, c[0], err)
		}
		if files, err := ParseDiffFiles(two); err != nil || len(files) != 2 {
			t.Errorf("two files: %q", two)
		}
	}
	system = ""
	for _, diff := range []string{"INVENTED\n" + good + "\n-a\n+b\n", " INVENTED\n" + good + "\n-a\n+b\n", good + "\n-a\n+b\nINVENTED\n", good + "\n-a\n+b\n INVENTED\n", good + "\n-a\n+b\n+INVENTED\n", good + "\n-a\n"} {
		if d, _, _, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: diff}); d != "REJECT" || system != "" {
			t.Errorf("%q was sent to the model", diff)
		}
	}
	system = ""
	if d, _, _, _, _ := r.evaluate(context.Background(), Proposal{Host: "node1", Diff: "no diff"}); d != "REJECT" || system != "" {
		t.Error("a diff that cannot be read was sent to the model")
	}
}
