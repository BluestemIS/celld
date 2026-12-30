package gitops

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

type fakeSys struct {
	mu       sync.Mutex
	restarts []string
}

func (f *fakeSys) IsActive(_ context.Context, _ string) (string, error) { return "active", nil }
func (f *fakeSys) Restart(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarts = append(f.restarts, unit)
	return nil
}

func writeTestPEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func setupMTLSBroker(t *testing.T, hosts []string) (string, string, map[string][2]string, func()) {
	t.Helper()
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caFile := filepath.Join(dir, "ca.crt")
	writeTestPEM(t, caFile, "CERTIFICATE", caDER)

	certs := make(map[string][2]string)
	for i, h := range hosts {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: h + ".mesh.example"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:    []string{h + ".mesh.example", "localhost"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
		keyDER, _ := x509.MarshalECPrivateKey(key)
		cp, kp := filepath.Join(dir, h+".crt"), filepath.Join(dir, h+".key")
		writeTestPEM(t, cp, "CERTIFICATE", der)
		writeTestPEM(t, kp, "EC PRIVATE KEY", keyDER)
		certs[h] = [2]string{cp, kp}
	}

	b := certs["broker"]
	natsConf := filepath.Join(dir, "nats.conf")
	_ = os.WriteFile(natsConf, []byte(fmt.Sprintf(`
server_name: "test-broker"
listen: "127.0.0.1:-1"
jetstream { store_dir: %q }
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  verify_and_map: true
}
`, filepath.Join(dir, "js"), b[0], b[1], caFile)), 0o600)
	srv, err := broker.Start(natsConf)
	if err != nil {
		t.Fatal(err)
	}
	return srv.ClientURL(), caFile, certs, srv.Shutdown
}

func TestPullGitOpsConverge(t *testing.T) {
	dir := t.TempDir()
	repo := initTestRepo(t, dir)
	natsURL, caFile, certs, shutdown := setupMTLSBroker(t, []string{"broker", "mgmt1", "node1"})
	defer shutdown()

	monKey := filepath.Join(dir, "mon.key")
	node1Key := filepath.Join(dir, "node1.key")
	monPub, _ := GenerateKeypair(monKey)
	node1Pub, _ := GenerateKeypair(node1Key)
	trustFile := filepath.Join(dir, "trusted.yaml")
	td, _ := yaml.Marshal(map[string]any{
		"hosts": []TrustedHost{
			{Host: "mgmt1", Hypervisor: "hv2", PubKeyB64: monPub, Roles: []string{envelope.Steward}},
			{Host: "node1", Hypervisor: "hv1", PubKeyB64: node1Pub, Roles: []string{envelope.Node}},
		},
	})
	_ = os.WriteFile(trustFile, td, 0o644)
	trust, _ := LoadTrustStore(trustFile)

	sw := controltest.New(t)
	connect := func(h string) *nervous.Client {
		role := "serve"
		if h == "mgmt1" {
			role = "steward"
		}
		nc, err := nervous.Connect(nervous.Config{
			Gate: authority.New(role, authority.Enforce),
			URL:  natsURL, CertFile: certs[h][0], KeyFile: certs[h][1], CAFile: caFile, Name: h, Control: sw.Host()})
		if err != nil {
			t.Fatal(err)
		}
		return nc
	}
	monNC := connect("mgmt1")
	defer monNC.Close()
	node1NC := connect("node1")
	execNC, err := nervous.Connect(nervous.Config{Gate: authority.New("execd", authority.Enforce), URL: natsURL, CertFile: certs["node1"][0], KeyFile: certs["node1"][1], CAFile: caFile, Name: "execd", Control: sw.Host()})
	if err != nil {
		t.Fatal(err)
	}
	defer execNC.Close()
	defer node1NC.Close()
	sw.Start(t, node1NC)

	st, err := NewSteward(StewardConfig{Host: "mgmt1", KeyFile: monKey, TrustedKeysFile: trustFile, RepoDir: repo, SeenFile: filepath.Join(dir, "seen-steward.log")}, monNC, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = st.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)

	localConf := filepath.Join(dir, "db.conf")
	_ = os.WriteFile(localConf, []byte("DRIFTED=1\n"), 0o644)
	fsys := &fakeSys{}
	node1Priv, _ := LoadPrivateKey(node1Key)
	guard, err := envelope.NewGuard("converge", filepath.Join(dir, "seen-converge.log"), trust)
	if err != nil {
		t.Fatal(err)
	}
	conv := NewConverger("node1", PullConfig{
		Enabled:     true,
		IntervalSec: 60,
		GateHost:    "mgmt1",
		ManagedFiles: []ManagedFile{{
			RepoPath:  "hosts/node1/db.conf",
			LocalPath: localConf,
		}},
	}, node1NC, envelope.NewSigner("node1", envelope.Node, node1Priv), guard,
		exectest.Start(t, executor.Config{Host: "node1", Hypervisor: "hv1", BudgetFile: filepath.Join(dir, "budgets.json"), CooldownSec: 1,
			AllowFiles: []executor.FilePolicy{{LocalPath: localConf, RepoPath: "hosts/node1/db.conf", Mode: "0640", RestartUnit: "demo-db.service"}}}, execNC, fsys, trust))

	// 1. Drift repair via ConvergeOnce.
	changed, sha, err := conv.ConvergeOnce(ctx)
	if err != nil {
		t.Fatalf("ConvergeOnce: %v", err)
	}
	if changed != 1 || sha == "" {
		t.Fatalf("expected changed=1 sha!=empty, got changed=%d sha=%q", changed, sha)
	}
	got, _ := os.ReadFile(localConf)
	if string(got) != "BROKEN_FLAG=1\n" {
		t.Fatalf("expected converged content, got %q", got)
	}
	if fi, _ := os.Stat(localConf); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v is not the one of the executor", fi.Mode())
	}
	fsys.mu.Lock()
	if len(fsys.restarts) != 1 || fsys.restarts[0] != "demo-db.service" {
		t.Fatalf("expected demo-db.service restart, got %v", fsys.restarts)
	}
	fsys.mu.Unlock()

	// 2. Altered, foreign and old states are rejected without touching the local file.
	_ = os.WriteFile(localConf, []byte("KEEP_ME=1\n"), 0o644)
	// A change that was never committed must not be sent or approved.
	if err := os.WriteFile(filepath.Join(repo, "hosts/node1/db.conf"), []byte("NOT_COMMITTED=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hs, err := st.BuildHostState("node1")
	if err != nil {
		t.Fatal(err)
	}
	const file = "hosts/node1/db.conf"
	approval := hs.Approvals[file]
	if len(hs.Files) != 1 || len(hs.Approvals) != 1 || hs.Files[file] != "BROKEN_FLAG=1\n" {
		t.Fatalf("state is not the commit: %+v", hs)
	}
	if err := approval.Verify(trust, "node1", file, []byte(hs.Files[file]), time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(approval.Commit, hs.CommitSHA) || len(approval.Commit) != 40 {
		t.Fatalf("approval names commit %q, the state %q", approval.Commit, hs.CommitSHA)
	}
	old, _ := st.sign.Seal(envelope.State, StateSubject("node1"), hs)
	time.Sleep(5 * time.Millisecond)
	fresh, _ := st.sign.Seal(envelope.State, StateSubject("node1"), hs)
	altered := &nats.Msg{Subject: fresh.Subject, Header: fresh.Header, Data: bytes.Replace(fresh.Data, []byte("BROKEN_FLAG"), []byte("BROKEN_FLAX"), 1)}
	if _, err := conv.receive(altered); err == nil {
		t.Fatal("altered state accepted")
	}
	other := hs
	other.Host = "node3"
	foreign, _ := st.sign.Seal(envelope.State, StateSubject("node1"), other)
	if _, err := conv.receive(foreign); err == nil {
		t.Fatal("state of another host accepted")
	}
	if _, err := conv.receive(old); err == nil {
		t.Fatal("state older than the last one accepted")
	}
	got, _ = os.ReadFile(localConf)
	if string(got) != "KEEP_ME=1\n" {
		t.Fatalf("local file should be unchanged after rejected sig, got %q", got)
	}

	// A state without the approval of the Steward changes nothing, whatever the node thinks of it.
	bare := hs
	bare.Approvals = nil
	if n, err := conv.applyState(ctx, bare); n != 0 || err == nil || !strings.Contains(err.Error(), "approval_unsigned") {
		t.Fatalf("applied without approval: %d %v", n, err)
	}

	// 3. Fail-closed pause skips convergence.
	if err := sw.Pause(node1NC, control.All); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conv.ConvergeOnce(ctx); err == nil {
		t.Fatal("expected pause to block convergence")
	}
	if err := sw.Release(node1NC, control.All); err != nil {
		t.Fatal(err)
	}

	// 4. Instant push convergence via StateSubject.
	go func() { _ = conv.Run(ctx) }()
	time.Sleep(2 * time.Second) // the first poll changes the file, and changes of a file are a second apart
	_ = os.WriteFile(localConf, []byte("STALE=1\n"), 0o644)
	goodState, _ := st.BuildHostState("node1")
	if err := st.sign.Publish(monNC.Conn(), envelope.State, StateSubject("node1"), goodState); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := os.ReadFile(localConf)
		if string(cur) == "BROKEN_FLAG=1\n" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	cur, _ := os.ReadFile(localConf)
	t.Fatalf("push convergence did not update file, got %q", cur)
}

func TestGitOps(t *testing.T) {
	url, ca, certs, closeBroker := setupMTLSBroker(t, []string{"broker", "node1"})
	defer closeBroker()
	ctx := context.Background()
	for _, mode := range []authority.Mode{authority.Observe, authority.Shadow, authority.Disabled} {
		for _, role := range []string{"serve", "reviewer", "steward"} {
			nc, err := nervous.Connect(nervous.Config{
				Gate: authority.New(role, mode),
				URL:  url, CAFile: ca, CertFile: certs["node1"][0], KeyFile: certs["node1"][1]})
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			if role == "steward" {
				st, err := NewSteward(StewardConfig{Host: "fixture"}, nc, nil)
				if err != nil {
					t.Fatal(err)
				}
				st.HandleProposal(ctx, Proposal{Host: "node1"})
				st.HandleVerdict(ctx, PeerVerdict{})
				if _, err := st.BuildHostState("node1"); err == nil {
					t.Fatal("signed state")
				}
				if _, err := st.applyAndCommit(ctx, ReviewRequest{Proposal: Proposal{Host: "node1"}}, PeerVerdict{}); err == nil {
					t.Fatal("commit")
				}
				continue
			}
			reviewer, err := NewReviewer("node1", "hv", ReviewConfig{}, nc, nil)
			if err != nil || reviewer != nil {
				t.Fatal("reviewer constructed")
			}
			conv := NewConverger("node1", PullConfig{Enabled: true}, nc, nil, nil, nil)
			if _, _, err := conv.ConvergeOnce(ctx); err == nil || err.Error() != "authority denied convergence" {
				t.Fatal(err)
			}
			if _, err := conv.applyState(ctx, HostState{Host: "node1"}); err == nil || err.Error() != "authority denied convergence" {
				t.Fatal(err)
			}
		}
	}
}

// A proposer must not get one diff reviewed and another one committed.
func TestSwappedProposal(t *testing.T) {
	dir := t.TempDir()
	repo := initTestRepo(t, dir)
	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "mgmt1"})
	defer stop()
	keys := map[string]string{}
	var hosts []TrustedHost
	roles := map[string]string{"node1": envelope.Node, "node3": envelope.Reviewer, "mgmt1": envelope.Steward}
	for h, hv := range map[string]string{"node1": "hv1", "node3": "hv2", "mgmt1": "hv2"} {
		keys[h] = filepath.Join(dir, h+".key")
		pub, _ := GenerateKeypair(keys[h])
		hosts = append(hosts, TrustedHost{Host: h, Hypervisor: hv, PubKeyB64: pub, Roles: []string{roles[h]}})
	}
	td, _ := yaml.Marshal(map[string]any{"hosts": hosts})
	trustFile := filepath.Join(dir, "trusted.yaml")
	_ = os.WriteFile(trustFile, td, 0o600)
	sw := controltest.New(t)
	nc, err := nervous.Connect(nervous.Config{Control: sw.Host(), Gate: authority.New("steward", authority.Enforce), URL: url, CAFile: ca, CertFile: certs["mgmt1"][0], KeyFile: certs["mgmt1"][1]})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	sw.Start(t, nc)
	s, err := NewSteward(StewardConfig{Host: "mgmt1", KeyFile: keys["mgmt1"], TrustedKeysFile: trustFile, RepoDir: repo, SeenFile: filepath.Join(dir, "seen")}, nc, nil)
	if err != nil {
		t.Fatal(err)
	}
	propose := func(id, content string) Proposal {
		diff, _ := BuildUnifiedDiff("hosts/node1/db.conf", "BROKEN_FLAG=1\n", content)
		p := Proposal{ProposalID: id, IncidentID: "i", Host: "node1", Hypervisor: "hv1", Files: []string{"hosts/node1/db.conf"}, Diff: diff, Timestamp: time.Now().UTC(),
			BaseSHA256: map[string]string{"hosts/node1/db.conf": ContentHash("BROKEN_FLAG=1\n")}}
		k, _ := LoadPrivateKey(keys["node1"])
		p.ProposerSig = SignCanonical(k, p.CanonicalBytes())
		return p
	}
	verdict := func(p Proposal) PeerVerdict {
		v := PeerVerdict{ProposalID: p.ProposalID, ProposalDigest: p.Digest(), ReviewerHost: "node3", ReviewerHypervisor: "hv2", Decision: "APPROVE"}
		k, _ := LoadPrivateKey(keys["node3"])
		req := s.pending[p.ProposalID].req
		req.Proposal = p
		coSign(t, &v, k, req)
		return v
	}
	conf := func() string { b, _ := os.ReadFile(filepath.Join(repo, "hosts/node1/db.conf")); return string(b) }
	ctx := context.Background()
	good, bad := propose("x", "GOOD=1\n"), propose("x", "BAD=1\n")

	s.HandleProposal(ctx, bad)
	s.HandleVerdict(ctx, verdict(good)) // the review was of other content
	if conf() != "BROKEN_FLAG=1\n" {
		t.Fatalf("committed %q", conf())
	}
	s = func() *Steward { s.pending, s.done = map[string]pendingReview{}, map[string]bool{}; return s }()
	s.HandleProposal(ctx, good)
	s.HandleProposal(ctx, bad) // same ID, must not take the place of the first
	past := s.pending["x"].req
	past.Proposal = propose("old", "OLD=1\n")
	s.pending["old"] = pendingReview{past, time.Now().Add(-MaxPendingAge - time.Second)}
	s.HandleVerdict(ctx, verdict(s.pending["old"].req.Proposal))
	if conf() != "BROKEN_FLAG=1\n" {
		t.Fatalf("late verdict committed %q", conf())
	}
	// A pause of the host between review and commit stops the commit. Before, the Steward never asked.
	if err := sw.Pause(nc, "node1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyAndCommit(ctx, s.pending["x"].req, verdict(good)); err == nil || conf() != "BROKEN_FLAG=1\n" {
		t.Fatalf("committed while paused: %v %q", err, conf())
	}
	late := propose("y", "LATE=1\n")
	s.HandleProposal(ctx, late)
	if _, ok := s.pending["y"]; ok {
		t.Fatal("proposal accepted while paused")
	}
	if err := sw.Release(nc, "node1"); err != nil {
		t.Fatal(err)
	}
	s.HandleVerdict(ctx, verdict(good))
	if conf() != "GOOD=1\n" {
		t.Fatalf("got %q, want the reviewed content", conf())
	}
}

func TestStaleBaseCommitAndPreviewHashes(t *testing.T) {
	dir := t.TempDir()
	repo := initTestRepo(t, dir)
	keys := map[string]string{}
	var hosts []TrustedHost
	roles := map[string]string{"node1": envelope.Node, "node3": envelope.Reviewer, "mgmt1": envelope.Steward}
	for h, hv := range map[string]string{"node1": "hv1", "node3": "hv2", "mgmt1": "hv2"} {
		keys[h] = filepath.Join(dir, h+".key")
		pub, err := GenerateKeypair(keys[h])
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, TrustedHost{Host: h, Hypervisor: hv, PubKeyB64: pub, Roles: []string{roles[h]}})
	}
	td, _ := yaml.Marshal(map[string]any{"hosts": hosts})
	trustFile := filepath.Join(dir, "trusted.yaml")
	if err := os.WriteFile(trustFile, td, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewSteward(StewardConfig{Host: "mgmt1", KeyFile: keys["mgmt1"], TrustedKeysFile: trustFile, RepoDir: repo, SeenFile: filepath.Join(dir, "seen")}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	diff, err := BuildUnifiedDiff("hosts/node1/db.conf", "BROKEN_FLAG=1\n", "GOOD=1\n")
	if err != nil {
		t.Fatal(err)
	}
	head, err := s.git("rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const file = "hosts/node1/db.conf"
	after, err := s.preview(strings.TrimSpace(head), diff, []string{file})
	if err != nil || after[file] != "GOOD=1\n" {
		t.Fatalf("preview: %q %v", after, err)
	}
	// Working tree must remain untouched.
	if b, _ := os.ReadFile(filepath.Join(repo, "hosts/node1/db.conf")); string(b) != "BROKEN_FLAG=1\n" {
		t.Fatalf("preview mutated working tree: %q", string(b))
	}

	// Stale BaseCommit must be rejected.
	if err := s.checkBaseCommit("0000000deadbeef"); err == nil {
		t.Fatal("expected stale BaseCommit to be rejected")
	}
	head, err = s.git("rev-parse", "--short", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.checkBaseCommit(strings.TrimSpace(head)); err != nil {
		t.Fatalf("current short HEAD rejected: %v", err)
	}

	// The co-signatures survive a restart of the Steward, those that are over do not. What an older release has left is left out.
	issued := func(age time.Duration) peerPair {
		at := time.Now().Add(-age).UnixMilli()
		return peerPair{envelope.PeerApproval{SHA256: "aa", Issued: at}, envelope.PeerApproval{SHA256: "bb", Issued: at, Undoes: "aa"}}
	}
	if err := s.keepPeerApprovals("node1", map[string]peerPair{file: issued(30 * 24 * time.Hour), "hosts/node1/old.conf": issued(envelope.PeerApprovalTTL + time.Minute)}); err != nil {
		t.Fatal(err)
	}
	again := func() *Steward {
		s := &Steward{cfg: s.cfg}
		s.loadPeerApprovals()
		return s
	}
	if s := again(); s.peerApproval("node1", file, "aa") == nil || s.peerApproval("node1", file, "bb").Undoes != "aa" || s.peerApproval("node1", file, "cc") != nil {
		t.Fatalf("co-signatures after a restart: %+v", s.peerApprovals)
	} else if s.peerApproval("node1", "hosts/node1/old.conf", "aa") != nil {
		t.Fatal("a co-signature that is over was kept")
	}
	if err := os.WriteFile(s.peerApprovalsPath(), []byte(`{"node1":{"hosts/node1/db.conf":{"v":1,"host":"node1","sha256":"aa","iat":9999999999999}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := again(); s.peerApproval("node1", file, "aa") != nil {
		t.Fatal("co-signature of an older release")
	}
}
