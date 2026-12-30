package warden_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

type fakeIncus struct {
	mu           sync.Mutex
	instances    map[string]warden.InstanceInfo
	createdSnaps []string
	deletedSnaps []string
	restored     []string
	stopped      []string
	failStop     error
	failRestore  error
	started      []string
	restarted    []string
	zpoolOK      bool
	zpoolMsg     string
	backupActive bool
	unsettled    error
	onCreate     func()
	onStop       func()
	onStart      func() // the guest boots, from its snapshot if it was restored
	onBackup     func() // runs when the warden looks for a backup
}

func newFakeIncus() *fakeIncus {
	return &fakeIncus{
		instances: make(map[string]warden.InstanceInfo),
		zpoolOK:   true,
		zpoolMsg:  "all pools are healthy",
	}
}

func (f *fakeIncus) ListInstances(_ context.Context) ([]warden.InstanceInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]warden.InstanceInfo, 0, len(f.instances))
	for _, inst := range f.instances {
		cp := inst
		if cp.Config == nil && cp.Status != "Error" { // as Incus does it
			cp.Config = map[string]string{"volatile.uuid": inst.Name}
		}
		cp.Snapshots = append([]warden.SnapshotInfo(nil), inst.Snapshots...)
		out = append(out, cp)
	}
	return out, nil
}

func (f *fakeIncus) CreateSnapshot(_ context.Context, instance, name string) error {
	if f.onCreate != nil {
		f.onCreate()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[instance]
	if !ok {
		return fmt.Errorf("instance %s not found", instance)
	}
	inst.Snapshots = append(inst.Snapshots, warden.SnapshotInfo{Name: name, CreatedAt: time.Now().UTC()})
	f.instances[instance] = inst
	f.createdSnaps = append(f.createdSnaps, instance+"/"+name)
	return nil
}

func (f *fakeIncus) set(instance, status string) {
	i := f.instances[instance]
	i.Status = status
	f.instances[instance] = i
}

func (f *fakeIncus) StopInstance(_ context.Context, instance string) error {
	if f.onStop != nil {
		f.onStop()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failStop != nil {
		return f.failStop
	}
	f.stopped = append(f.stopped, instance)
	f.set(instance, "Stopped")
	return nil
}

func (f *fakeIncus) RestoreSnapshot(_ context.Context, instance, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.instances[instance].Status != "Stopped" {
		return fmt.Errorf("%s is not stopped", instance)
	}
	if f.failRestore != nil {
		return f.failRestore
	}
	f.restored = append(f.restored, instance+"/"+name)
	return nil
}

func (f *fakeIncus) DeleteSnapshot(_ context.Context, instance, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletedSnaps = append(f.deletedSnaps, instance+"/"+name)
	return nil
}

func (f *fakeIncus) StartInstance(_ context.Context, instance string) error {
	if f.onStart != nil {
		defer f.onStart()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, instance)
	f.set(instance, "Running")
	return nil
}

func (f *fakeIncus) RestartInstance(_ context.Context, instance string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarted = append(f.restarted, instance)
	if inst, ok := f.instances[instance]; ok {
		inst.Status = "Running"
		f.instances[instance] = inst
	}
	return nil
}

func (f *fakeIncus) CaptureLogs(_ context.Context, instance string) string {
	return "fake logs for " + instance
}

func (f *fakeIncus) ZPoolHealthy(_ context.Context) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zpoolOK, f.zpoolMsg
}

func (f *fakeIncus) Settled(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unsettled
}

func (f *fakeIncus) BackupActive(_ context.Context) bool {
	f.mu.Lock()
	hook := f.onBackup
	f.onBackup = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.backupActive
}

func writePEM(t *testing.T, path, typ string, der []byte) {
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

type testEnv struct {
	sw        *controltest.Switch
	dir       string
	natsURL   string
	caFile    string
	certs     map[string][2]string
	privKeys  map[string]string
	trustFile string
	trust     *gitops.TrustStore
	opikSpans []opik.Span
	opikMu    sync.Mutex
	started   bool
	cleanup   func()
}

func setupTestEnv(t *testing.T, hosts []string) *testEnv {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", caDER)

	certs := make(map[string][2]string, len(hosts))
	privKeys := make(map[string]string, len(hosts))
	var trustList []gitops.TrustedHost

	for i, h := range hosts {
		cn := h + ".mesh.example"
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:     []string{cn, "localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cp := filepath.Join(dir, h+".crt")
		kp := filepath.Join(dir, h+".key")
		writePEM(t, cp, "CERTIFICATE", der)
		writePEM(t, kp, "EC PRIVATE KEY", keyDER)
		certs[h] = [2]string{cp, kp}

		edPath := filepath.Join(dir, h+".ed25519")
		pub, err := gitops.GenerateKeypair(edPath)
		if err != nil {
			t.Fatal(err)
		}
		privKeys[h] = edPath
		role := envelope.Node
		if strings.HasPrefix(h, "hv") {
			role = envelope.Warden
		}
		trustList = append(trustList, gitops.TrustedHost{Host: h, Hypervisor: "hv2", PubKeyB64: pub, Roles: []string{role}})
	}

	trustFile := filepath.Join(dir, "trusted.yaml")
	td, _ := yaml.Marshal(map[string]any{"hosts": trustList})
	if err := os.WriteFile(trustFile, td, 0o644); err != nil {
		t.Fatal(err)
	}
	trust, err := gitops.LoadTrustStore(trustFile)
	if err != nil {
		t.Fatal(err)
	}

	bCert := certs["broker"]
	natsConf := filepath.Join(dir, "nats.conf")
	confText := fmt.Sprintf(`
server_name: "test-broker"
listen: "127.0.0.1:-1"
jetstream {
  store_dir: %q
}
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  verify_and_map: true
}
`, filepath.Join(dir, "js"), bCert[0], bCert[1], caFile)
	if err := os.WriteFile(natsConf, []byte(confText), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := broker.Start(natsConf)
	if err != nil {
		t.Fatal(err)
	}

	env := &testEnv{
		sw:        controltest.New(t),
		dir:       dir,
		natsURL:   srv.ClientURL(),
		caFile:    caFile,
		certs:     certs,
		privKeys:  privKeys,
		trustFile: trustFile,
		trust:     trust,
	}
	opikSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/spans") {
			var s opik.Span
			if json.NewDecoder(r.Body).Decode(&s) == nil {
				env.opikMu.Lock()
				env.opikSpans = append(env.opikSpans, s)
				env.opikMu.Unlock()
			}
		}
		w.WriteHeader(http.StatusCreated)
	}))
	env.cleanup = func() {
		opikSrv.Close()
		srv.Shutdown()
	}
	// Stash opik URL via env map? Return it directly instead.
	t.Cleanup(env.cleanup)
	_ = opikSrv
	env.dir = dir + "\x00" + opikSrv.URL
	return env
}

func (e *testEnv) baseDir() string {
	return strings.SplitN(e.dir, "\x00", 2)[0]
}

func (e *testEnv) opikURL() string {
	return strings.SplitN(e.dir, "\x00", 2)[1]
}

func (e *testEnv) connect(t *testing.T, host string) *nervous.Client {
	return e.connectMode(t, host, authority.Enforce)
}
func (e *testEnv) connectMode(t *testing.T, host string, mode authority.Mode) *nervous.Client {
	t.Helper()
	return e.connectAs(t, host, "warden", mode)
}
func (e *testEnv) connectAs(t *testing.T, host, role string, mode authority.Mode) *nervous.Client {
	t.Helper()
	nc, err := nervous.Connect(nervous.Config{
		Gate:     authority.New(role, mode),
		URL:      e.natsURL,
		CertFile: e.certs[host][0],
		KeyFile:  e.certs[host][1],
		CAFile:   e.caFile,
		Name:     host,
		Control:  e.sw.Host(),
	})
	if err != nil {
		t.Fatalf("connect %s: %v", host, err)
	}
	t.Cleanup(nc.Close)
	if !e.started {
		e.started = true
		e.sw.Start(t, nc)
	}
	return nc
}

// seal signs body with the key of host.
func (e *testEnv) seal(t *testing.T, host, typ, subject string, body any) *nats.Msg {
	t.Helper()
	key, err := gitops.LoadPrivateKey(e.privKeys[host])
	if err != nil {
		t.Fatal(err)
	}
	m, err := envelope.NewSigner(host, envelope.Node, key).Seal(typ, subject, body)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func publish(t *testing.T, nc *nervous.Client, m *nats.Msg) {
	t.Helper()
	if err := nc.Conn().PublishMsg(m); err != nil {
		t.Fatal(err)
	}
	if err := nc.Conn().FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}
}

func sendSnapshotReq(t *testing.T, nc *nervous.Client, env *testEnv, req warden.SnapshotRequest) warden.SnapshotGrant {
	t.Helper()
	ch := make(chan warden.SnapshotGrant, 1)
	guard, err := envelope.NewGuard("test", "", env.trust)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := nc.SubscribeAll(warden.SnapshotGrantSubject(req.Hypervisor, req.RequestID), func(m *nats.Msg) {
		g, _, err := envelope.Receive[warden.SnapshotGrant](guard, envelope.SnapshotGrant, m)
		if err != nil {
			t.Errorf("grant: %v", err)
			return
		}
		ch <- g
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	publish(t, nc, env.seal(t, req.Host, envelope.SnapshotRequest, warden.SnapshotRequestSubject(req.Host), req))

	select {
	case g := <-ch:
		return g
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for SnapshotGrant for req=%s", req.RequestID)
		return warden.SnapshotGrant{}
	}
}

func startWarden(t *testing.T, env *testEnv, nc *nervous.Client, cfg warden.Config, runner *fakeIncus) context.CancelFunc {
	t.Helper()
	cfg.Host = "hv2"
	cfg.KeyFile = env.privKeys["hv2"]
	cfg.TrustedKeysFile = env.trustFile
	cfg.SeenFile = filepath.Join(env.baseDir(), "seen.log")
	cfg.BudgetFile = filepath.Join(env.baseDir(), "budgets.json")
	if cfg.MetricsFile == "" {
		cfg.MetricsFile = filepath.Join(env.baseDir(), "rhizod_warden.prom")
	}
	oc, err := opik.New(opik.Config{URL: env.opikURL(), Project: "rhizod-test"})
	if err != nil {
		t.Fatal(err)
	}
	w, err := warden.New(cfg, nc, oc, runner)
	if err != nil {
		t.Fatal(err)
	}
	w.SetRollbackWait(3 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	time.Sleep(150 * time.Millisecond)
	return func() { cancel(); <-done }
}

func TestWardenSnapshotGrantAndBootVerified(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	wnc := env.connect(t, "hv2")
	dnc := env.connect(t, "node1")

	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}

	startWarden(t, env, wnc, warden.Config{
		RollbackAllowlist: []string{"node1"},
		MinRollbackSec:    1,
		MaxRollbackSec:    60,
		PollIntervalSec:   60,
	}, fake)

	req := warden.SnapshotRequest{
		RequestID:        "req-happy-01",
		IncidentID:       protocol.NewIncidentID(),
		Host:             "node1",
		Hypervisor:       "hv2",
		Instance:         "node1",
		Reason:           "happy path test",
		RollbackAfterSec: 2,
		Timestamp:        time.Now().UTC(),
	}

	grant := sendSnapshotReq(t, dnc, env, req)
	if !grant.Approved {
		t.Fatalf("expected approved grant, got denied: %s", grant.Reason)
	}

	// Send signed BootVerified{Healthy: true} to disarm rollback timer.
	bv := warden.BootVerified{
		RequestID:  req.RequestID,
		IncidentID: req.IncidentID,
		Host:       "node1",
		Hypervisor: "hv2",
		Instance:   "node1",
		Healthy:    true,
		Detail:     "services healthy",
		Timestamp:  time.Now().UTC(),
	}
	publish(t, dnc, env.seal(t, "node1", envelope.BootVerified, warden.BootVerifiedSubject("node1"), bv))

	// Wait past rollback deadline and ensure RestoreSnapshot was NOT called.
	time.Sleep(2500 * time.Millisecond)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.createdSnaps) != 1 {
		t.Fatalf("expected 1 created snapshot, got %v", fake.createdSnaps)
	}
	if len(fake.restored) != 0 {
		t.Fatalf("expected no rollback after BootVerified, got %v", fake.restored)
	}
}

func TestWardenAutonomousRollbackOnTimeout(t *testing.T) {
	testRollbackTimeout(t, false)
}
func TestGuestPausedAfterGrant(t *testing.T) {
	testRollbackTimeout(t, true)
}
func testRollbackTimeout(t *testing.T, pauseGuest bool) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	wnc := env.connect(t, "hv2")
	dnc := env.connect(t, "node1")

	audits := make(chan protocol.AuditEvent, 8)
	_, err := dnc.SubscribeAll("mesh.audit.hv2", func(m *nats.Msg) {
		var a protocol.AuditEvent
		if json.Unmarshal(m.Data, &a) == nil {
			audits <- a
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}

	startWarden(t, env, wnc, warden.Config{
		RollbackAllowlist: []string{"node1"},
		MinRollbackSec:    1,
		MaxRollbackSec:    60,
		PollIntervalSec:   60,
	}, fake)

	incID := protocol.NewIncidentID()
	req := warden.SnapshotRequest{
		RequestID:        "req-rb-01",
		IncidentID:       incID,
		Host:             "node1",
		Hypervisor:       "hv2",
		Instance:         "node1",
		Reason:           "timeout rollback test",
		RollbackAfterSec: 1,
		Timestamp:        time.Now().UTC(),
	}

	grant := sendSnapshotReq(t, dnc, env, req)
	if !grant.Approved {
		t.Fatalf("expected approved grant, got denied: %s", grant.Reason)
	}

	if pauseGuest {
		if err := env.sw.Pause(dnc, "node1"); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			data, _ := os.ReadFile(filepath.Join(env.baseDir(), "rhizod_warden.prom"))
			if strings.Contains(string(data), `result="skipped"} 1`) {
				if !strings.Contains(string(data), "rhizod_warden_armed_rollbacks 1") {
					t.Fatal("pending grant lost")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("rollback not suspended")
			}
			time.Sleep(20 * time.Millisecond)
		}
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if len(fake.restored)+len(fake.started) != 0 {
			t.Fatal("guest pause ignored")
		}
		return
	}
	// Wait for autonomous rollback audit event.
	deadline := time.After(5 * time.Second)
	var sawRollback bool
	for !sawRollback {
		select {
		case a := <-audits:
			if a.Event == "warden_rollback" && a.Result == "restored" {
				sawRollback = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for warden_rollback audit event")
		}
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	want := "node1/" + grant.SnapshotName
	if len(fake.restored) != 1 || fake.restored[0] != want {
		t.Fatalf("expected restored=[%s], got %v", want, fake.restored)
	}
	if len(fake.started) != 1 || fake.started[0] != "node1" {
		t.Fatalf("expected started=[node1], got %v", fake.started)
	}

	var sawSpan bool
	spanDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(spanDeadline) && !sawSpan {
		env.opikMu.Lock()
		for _, s := range env.opikSpans {
			if s.Name == "warden_rollback" && s.TraceID == incID {
				sawSpan = true
				break
			}
		}
		env.opikMu.Unlock()
		if !sawSpan {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if !sawSpan {
		t.Fatalf("expected Opik warden_rollback span under trace %s", incID)
	}
}

func waitMetric(t *testing.T, env *testEnv, want string) {
	t.Helper()
	var data []byte
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		data, _ = os.ReadFile(filepath.Join(env.baseDir(), "rhizod_warden.prom"))
		if strings.Contains(string(data), want) {
			return
		}
	}
	t.Fatalf("no metric %s in:\n%s", want, data)
}

// A recorded request would make the warden take a snapshot, arm the timer and roll the guest back again.
func TestReplayedRequestDoesNothing(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	dnc := env.connect(t, "node1")
	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}
	cfg := warden.Config{RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1, MaxRollbackSec: 60, PollIntervalSec: 60}
	stop := startWarden(t, env, env.connect(t, "hv2"), cfg, fake)

	req := warden.SnapshotRequest{RequestID: "req-replay", IncidentID: protocol.NewIncidentID(), Host: "node1", Hypervisor: "hv2",
		Instance: "node1", RollbackAfterSec: 1, Timestamp: time.Now().UTC()}
	recorded := env.seal(t, "node1", envelope.SnapshotRequest, warden.SnapshotRequestSubject("node1"), req)
	publish(t, dnc, recorded)
	restores := func() int { fake.mu.Lock(); defer fake.mu.Unlock(); return len(fake.restored) }
	for end := time.Now().Add(5 * time.Second); restores() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the first request did not run to its rollback")
		}
	}

	publish(t, dnc, recorded)
	waitMetric(t, env, `reason="replay"} 1`)
	// The warden restarts and must still know the message.
	stop()
	time.Sleep(200 * time.Millisecond)
	_ = os.Remove(filepath.Join(env.baseDir(), "rhizod_warden.prom"))
	startWarden(t, env, env.connect(t, "hv2"), cfg, fake)
	publish(t, dnc, recorded)
	waitMetric(t, env, `reason="replay"} 1`)
	// The JSON of the request without an envelope is what an earlier version accepted.
	publish(t, dnc, &nats.Msg{Subject: recorded.Subject, Data: recorded.Data})
	waitMetric(t, env, `reason="unsigned"} 1`)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.createdSnaps) != 1 || len(fake.restored) != 1 {
		t.Fatalf("snapshots %v, rollbacks %v, want one of each", fake.createdSnaps, fake.restored)
	}
}

func TestWardenPolicyRejections(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1", "node3"})
	wnc := env.connect(t, "hv2")
	dnc := env.connect(t, "node1")

	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running"}
	fake.instances["node3"] = warden.InstanceInfo{Name: "node3", Status: "Running"}

	startWarden(t, env, wnc, warden.Config{
		RollbackAllowlist: []string{"node1"}, // node3 intentionally excluded
		MinRollbackSec:    1,
		MaxRollbackSec:    60,
		PollIntervalSec:   60,
	}, fake)

	// 1. Cross-host request: node1 tries to snapshot node3.
	r1 := warden.SnapshotRequest{
		RequestID: "rej-cross", IncidentID: protocol.NewIncidentID(),
		Host: "node1", Hypervisor: "hv2", Instance: "node3",
		RollbackAfterSec: 10, Timestamp: time.Now().UTC(),
	}
	if g := sendSnapshotReq(t, dnc, env, r1); g.Approved {
		t.Fatal("expected cross-host request to be denied")
	}

	// 2. Non-allowlisted host.
	r2 := warden.SnapshotRequest{
		RequestID: "rej-allow", IncidentID: protocol.NewIncidentID(),
		Host: "node3", Hypervisor: "hv2", Instance: "node3",
		RollbackAfterSec: 10, Timestamp: time.Now().UTC(),
	}
	if g := sendSnapshotReq(t, dnc, env, r2); g.Approved {
		t.Fatal("expected non-allowlisted host to be denied")
	}

	// 3. Signed by another host. The warden gives no answer.
	r3 := warden.SnapshotRequest{
		RequestID: "rej-sig", IncidentID: protocol.NewIncidentID(),
		Host: "node1", Hypervisor: "hv2", Instance: "node1",
		RollbackAfterSec: 10, Timestamp: time.Now().UTC(),
	}
	node3Key, _ := gitops.LoadPrivateKey(env.privKeys["node3"])
	forged, err := envelope.NewSigner("node1", envelope.Node, node3Key).Seal(envelope.SnapshotRequest, warden.SnapshotRequestSubject("node1"), r3)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, dnc, forged)
	waitMetric(t, env, `rhizod_messages_refused_total{receiver="warden",reason="signature"} 1`)

	// 4. guest-backup.service active.
	fake.mu.Lock()
	fake.backupActive = true
	fake.mu.Unlock()
	r4 := warden.SnapshotRequest{
		RequestID: "rej-backup", IncidentID: protocol.NewIncidentID(),
		Host: "node1", Hypervisor: "hv2", Instance: "node1",
		RollbackAfterSec: 10, Timestamp: time.Now().UTC(),
	}
	if g := sendSnapshotReq(t, dnc, env, r4); g.Approved {
		t.Fatal("expected request during active backup to be denied")
	}
	fake.mu.Lock()
	fake.backupActive = false
	fake.mu.Unlock()

	// 5. Global pause active.
	if err := env.sw.Pause(wnc, control.All); err != nil {
		t.Fatal(err)
	}
	r5 := warden.SnapshotRequest{
		RequestID: "rej-pause", IncidentID: protocol.NewIncidentID(),
		Host: "node1", Hypervisor: "hv2", Instance: "node1",
		RollbackAfterSec: 10, Timestamp: time.Now().UTC(),
	}
	if g := sendSnapshotReq(t, dnc, env, r5); g.Approved {
		t.Fatal("expected request during global pause to be denied")
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.createdSnaps) != 0 {
		t.Fatalf("expected 0 snapshots created across rejections, got %v", fake.createdSnaps)
	}
}

func TestWardenOCIObserveAndHeal(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2"})
	wnc := env.connect(t, "hv2")

	symptoms := make(chan protocol.Symptom, 16)
	_, err := wnc.SubscribeAll("mesh.symptoms.hv2.>", func(m *nats.Msg) {
		var s protocol.Symptom
		if json.Unmarshal(m.Data, &s) == nil {
			symptoms <- s
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	fake := newFakeIncus()
	fake.instances["obs-app"] = warden.InstanceInfo{Name: "obs-app", Status: "Stopped"}
	fake.instances["heal-app"] = warden.InstanceInfo{Name: "heal-app", Status: "Stopped"}
	fake.instances["backup-node1"] = warden.InstanceInfo{Name: "backup-node1", Status: "Running"}

	obsTrue := true
	obsFalse := false
	metricsPath := filepath.Join(env.baseDir(), "rhizod_warden.prom")
	startWarden(t, env, wnc, warden.Config{
		MetricsFile:     metricsPath,
		PollIntervalSec: 60,
		OCIApps: []warden.OCIAppConfig{
			{Name: "obs-app", ObserveOnly: &obsTrue},
			{Name: "heal-app", ObserveOnly: &obsFalse, CooldownSec: 1},
		},
	}, fake)

	time.Sleep(400 * time.Millisecond)

	fake.mu.Lock()
	restarted := append([]string(nil), fake.restarted...)
	fake.mu.Unlock()
	if len(restarted) != 1 || restarted[0] != "heal-app" {
		t.Fatalf("expected only heal-app restarted, got %v", restarted)
	}

	metrics, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatal(err)
	}
	ms := string(metrics)
	for _, want := range []string{
		`rhizod_warden_up 1`,
		`rhizod_control_usable{role="warden"} 1`,
		`rhizod_warden_zpool_healthy 1`,
		`rhizod_warden_oci_running{instance="obs-app"} 0`,
		`rhizod_warden_oci_running{instance="heal-app"} 0`,
		`rhizod_warden_replica_running{instance="backup-node1"} 1`,
	} {
		if !strings.Contains(ms, want) {
			t.Fatalf("metrics missing %q:\n%s", want, ms)
		}
	}

	var sawReplicaSymptom, sawObsSymptom bool
drain:
	for {
		select {
		case s := <-symptoms:
			if s.Code == "replica_running" && s.Unit == "incus:backup-node1" {
				sawReplicaSymptom = true
			}
			if s.Unit == "incus:obs-app" {
				sawObsSymptom = true
			}
		default:
			break drain
		}
	}
	if !sawReplicaSymptom || !sawObsSymptom {
		t.Fatalf("expected replica and obs-app symptoms (replica=%v obs=%v)", sawReplicaSymptom, sawObsSymptom)
	}
}

func TestWardenPrunesOnlyRhizodSnapshots(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	wnc := env.connect(t, "hv2")
	dnc := env.connect(t, "node1")

	old := time.Now().UTC().Add(-10 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-24 * time.Hour)

	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{
		Name:   "node1",
		Status: "Running",
		Snapshots: []warden.SnapshotInfo{
			{Name: "nightly-20260101-0100", CreatedAt: old},
			{Name: "manual-keep", CreatedAt: old},
			{Name: "rhizod-old-001", CreatedAt: old},
			{Name: "rhizod-recent-002", CreatedAt: recent},
		},
	}

	startWarden(t, env, wnc, warden.Config{
		RollbackAllowlist: []string{"node1"},
		SnapshotKeepDays:  7,
		MinRollbackSec:    1,
		MaxRollbackSec:    60,
		PollIntervalSec:   60,
	}, fake)

	req := warden.SnapshotRequest{
		RequestID: "req-prune-01", IncidentID: protocol.NewIncidentID(),
		Host: "node1", Hypervisor: "hv2", Instance: "node1",
		RollbackAfterSec: 30, Timestamp: time.Now().UTC(),
	}

	grant := sendSnapshotReq(t, dnc, env, req)
	if !grant.Approved {
		t.Fatalf("expected approved grant, got %s", grant.Reason)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.deletedSnaps) != 1 || fake.deletedSnaps[0] != "node1/rhizod-old-001" {
		t.Fatalf("expected ONLY node1/rhizod-old-001 deleted, got %v", fake.deletedSnaps)
	}
}

func TestPassiveWarden(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	for _, mode := range []authority.Mode{authority.Observe, authority.Shadow} {
		t.Run(string(mode), func(t *testing.T) {
			nc := env.connectMode(t, "hv2", mode)
			fake := newFakeIncus()
			fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Stopped"}
			observe := false
			cfg := warden.Config{Host: "hv2", BudgetFile: filepath.Join(t.TempDir(), "budgets.json"), OCIApps: []warden.OCIAppConfig{{Name: "node1", ObserveOnly: &observe}}, RollbackAllowlist: []string{"node1"}, MetricsFile: filepath.Join(t.TempDir(), "warden.prom")}
			w, err := warden.New(cfg, nc, nil, fake)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- w.Run(ctx) }()
			deadline := time.Now().Add(3 * time.Second)
			for {
				data, _ := os.ReadFile(cfg.MetricsFile)
				if strings.Contains(string(data), "restart_oci") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no denial metric")
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.restarted)+len(fake.createdSnaps)+len(fake.deletedSnaps)+len(fake.restored)+len(fake.started) != 0 {
				t.Fatal("passive warden acted")
			}
		})
	}
}

// The guest is paused after the warden has checked the switch and before it takes the snapshot.
func TestPauseBetweenCheckAndSnapshot(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2", "node1"})
	wnc, dnc := env.connect(t, "hv2"), env.connect(t, "node1")
	fake := newFakeIncus()
	fake.instances["node1"] = warden.InstanceInfo{Name: "node1", Status: "Running", Type: "container"}
	fake.onBackup = func() {
		if err := env.sw.Pause(wnc, "node1"); err != nil {
			t.Error(err)
		}
	}
	startWarden(t, env, wnc, warden.Config{RollbackAllowlist: []string{"node1"}, MinRollbackSec: 1, MaxRollbackSec: 60, PollIntervalSec: 60}, fake)
	g := sendSnapshotReq(t, dnc, env, warden.SnapshotRequest{RequestID: "r", IncidentID: "i", Host: "node1", Hypervisor: "hv2", Instance: "node1", RollbackAfterSec: 1, Timestamp: time.Now().UTC()})
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if g.Approved || !strings.Contains(g.Reason, "paused") || len(fake.createdSnaps) != 0 {
		t.Fatalf("%+v, snapshots %v", g, fake.createdSnaps)
	}
}

// An app can be paused alone. Before, only the pause of the hypervisor counted for it.
func TestPausedAppIsNotRestarted(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2"})
	wnc := env.connect(t, "hv2")
	if err := env.sw.Pause(wnc, "app-a"); err != nil {
		t.Fatal(err)
	}
	fake := newFakeIncus()
	no := false
	var apps []warden.OCIAppConfig
	for _, n := range []string{"app-a", "app-b"} {
		fake.instances[n] = warden.InstanceInfo{Name: n, Status: "Stopped"}
		apps = append(apps, warden.OCIAppConfig{Name: n, ObserveOnly: &no})
	}
	startWarden(t, env, wnc, warden.Config{PollIntervalSec: 60, OCIApps: apps}, fake)
	restarted := func() string { fake.mu.Lock(); defer fake.mu.Unlock(); return strings.Join(fake.restarted, " ") }
	for end := time.Now().Add(5 * time.Second); restarted() == "" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	time.Sleep(300 * time.Millisecond)
	if got := restarted(); got != "app-b" {
		t.Fatalf("restarted %q", got)
	}
}

// App restarts are counted across a restart of the warden. A restart that a pause stops uses nothing up.
func TestAppLimitSurvivesRestart(t *testing.T) {
	env := setupTestEnv(t, []string{"broker", "hv2"})
	wnc := env.connect(t, "hv2")
	no := false
	cfg := warden.Config{PollIntervalSec: 60, OCIApps: []warden.OCIAppConfig{{Name: "app", ObserveOnly: &no, MaxPerHour: 2, CooldownSec: 1}}}
	total := 0
	round := func() {
		fake := newFakeIncus()
		fake.instances["app"] = warden.InstanceInfo{Name: "app", Status: "Stopped"}
		stop := startWarden(t, env, wnc, cfg, fake)
		time.Sleep(1200 * time.Millisecond) // one round, and the cooldown
		stop()
		fake.mu.Lock()
		defer fake.mu.Unlock()
		total += len(fake.restarted)
	}
	if err := env.sw.Pause(wnc, "app"); err != nil {
		t.Fatal(err)
	}
	round()
	if total != 0 {
		t.Fatal("restarted while paused")
	}
	if err := env.sw.Release(wnc, "app"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		round()
	}
	if total != 2 {
		t.Fatalf("%d restarts, limit 2", total)
	}
}
