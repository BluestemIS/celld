package node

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
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

type stubSys struct {
	mu        sync.Mutex
	state     string
	unsettled error
	restarts  int
}

func (s *stubSys) IsActive(_ context.Context, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, nil
}
func (s *stubSys) Settled(context.Context, string) (string, error) { return s.state, s.unsettled }
func (s *stubSys) Restart(_ context.Context, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = "active"
	s.restarts++
	return nil
}

func writeDurPEM(t *testing.T, path, typ string, der []byte) {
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

// hands starts the executor of the host of cfg. It shares the budget file with the node, as on a real host.
func hands(t *testing.T, cfg Config, sys exectest.Units) exectest.Exec {
	t.Helper()
	return exectest.Start(t, executor.Config{Host: cfg.Host, Hypervisor: cfg.Hypervisor, BudgetFile: cfg.BudgetFile, CooldownSec: cfg.CooldownSec, MaxPerHour: cfg.MaxPerHour,
		AllowUnits: []executor.UnitPolicy{{Name: "demo-db.service"}, {Name: "app.service"}}}, testExec, sys, nil)
}

// testExec is the connection of the executor next to the last test node.
var testExec *nervous.Client

// testSwitch is the pause switch of the last test node.
var testSwitch *controltest.Switch

func newDurabilityTestNode(t *testing.T, sys *stubSys, mode authority.Mode) (*Node, *nervous.Client, func() []map[string]any, <-chan protocol.AuditEvent) {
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
	writeDurPEM(t, caFile, "CERTIFICATE", caDER)

	mint := func(i int64, cn string) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(i), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:    []string{cn, "localhost"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &k.PublicKey, caKey)
		kd, _ := x509.MarshalECPrivateKey(k)
		cp, kp := filepath.Join(dir, cn+".crt"), filepath.Join(dir, cn+".key")
		writeDurPEM(t, cp, "CERTIFICATE", der)
		writeDurPEM(t, kp, "EC PRIVATE KEY", kd)
		return cp, kp
	}
	bc, bk := mint(2, "broker.mesh.example")
	dc, dk := mint(3, "node1.mesh.example")

	natsConf := filepath.Join(dir, "nats.conf")
	_ = os.WriteFile(natsConf, []byte(fmt.Sprintf(`
server_name: "dur-broker"
listen: "127.0.0.1:-1"
jetstream { store_dir: %q }
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  verify_and_map: true
}
`, filepath.Join(dir, "js"), bc, bk, caFile)), 0o600)
	srv, err := broker.Start(natsConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Shutdown)

	sw := controltest.New(t)
	testSwitch = sw
	nc, err := nervous.Connect(nervous.Config{
		Control: sw.Host(),
		Gate:    authority.New("serve", mode),
		URL:     srv.ClientURL(), CertFile: dc, KeyFile: dk, CAFile: caFile, Name: "node1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	sw.Start(t, nc)
	testExec, err = nervous.Connect(nervous.Config{Control: sw.Host(), Gate: authority.New("execd", authority.Enforce), URL: srv.ClientURL(), CertFile: dc, KeyFile: dk, CAFile: caFile, Name: "execd"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(testExec.Close)

	audits := make(chan protocol.AuditEvent, 16)
	_, err = nc.SubscribeAll("mesh.audit.node1", func(m *nats.Msg) {
		var a protocol.AuditEvent
		if json.Unmarshal(m.Data, &a) == nil {
			audits <- a
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	var mu sync.Mutex
	var updates []map[string]any
	qdrant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/points/payload") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			updates = append(updates, body)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(qdrant.Close)

	cfg := Config{
		Host:                "node1",
		Hypervisor:          "hv1",
		PollIntervalSec:     60,
		CooldownSec:         60,
		MaxPerHour:          5,
		BudgetFile:          filepath.Join(dir, "budgets.json"),
		DurabilityVerifySec: 1,
		Memory: memory.Config{
			Enabled:    true,
			QdrantURL:  qdrant.URL,
			Collection: "rhizod_antibodies",
			EmbedURL:   qdrant.URL,
			EmbedModel: "test",
			VectorSize: 3,
		},
		Units: []UnitConfig{{Name: "demo-db.service"}},
	}
	c := New(cfg, nc, sys, hands(t, cfg, sys))

	getUpdates := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), updates...)
	}
	return c, nc, getUpdates, audits
}

func TestDurabilityAntibodyVerified(t *testing.T) {
	sys := &stubSys{state: "active"}
	c, _, getUpdates, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	abID := protocol.NewIncidentID()
	incID := protocol.NewIncidentID()
	now := time.Now().UTC()
	c.mu.Lock()
	c.pendingDurability["demo-db.service"] = &durabilityWatch{
		AntibodyID: abID,
		IncidentID: incID,
		Unit:       "demo-db.service",
		StartedAt:  now.Add(-2 * time.Second),
		VerifyAt:   now.Add(-1 * time.Second),
	}
	c.mu.Unlock()

	c.Tick(context.Background())

	ups := getUpdates()
	if len(ups) != 1 {
		t.Fatalf("expected 1 Qdrant UpdateStatus call, got %d", len(ups))
	}
	pl := ups[0]["payload"].(map[string]any)
	if pl["outcome"] != "cured" || pl["status"] != "verified" || pl["verified_at"] == nil {
		t.Fatalf("unexpected verified payload: %+v", pl)
	}
	select {
	case a := <-audits:
		if a.Event != "antibody_verified" || a.Result != "verified" || a.IncidentID != incID {
			t.Fatalf("unexpected audit event: %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for antibody_verified audit event")
	}
}

func TestDurabilityAntibodyRelapsed(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, _, getUpdates, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	abID := protocol.NewIncidentID()
	incID := protocol.NewIncidentID()
	now := time.Now().UTC()
	c.mu.Lock()
	c.pendingDurability["demo-db.service"] = &durabilityWatch{
		AntibodyID: abID,
		IncidentID: incID,
		Unit:       "demo-db.service",
		StartedAt:  now,
		VerifyAt:   now.Add(10 * time.Minute),
	}
	c.mu.Unlock()

	c.Tick(context.Background())

	ups := getUpdates()
	if len(ups) != 1 {
		t.Fatalf("expected 1 Qdrant UpdateStatus call, got %d", len(ups))
	}
	pl := ups[0]["payload"].(map[string]any)
	if pl["outcome"] != "failed_attempt" || pl["status"] != "relapsed" {
		t.Fatalf("unexpected relapsed payload: %+v", pl)
	}
	select {
	case a := <-audits:
		if a.Event != "antibody_relapsed" || a.Result != "relapsed" || a.IncidentID != incID {
			t.Fatalf("unexpected audit event: %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for antibody_relapsed audit event")
	}
}

func TestSymptomAndInhibitedRecoveryJoinUpstreamIncidentID(t *testing.T) {
	sys := &stubSys{state: "failed"}
	c, nc, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)
	c.cfg.Dependencies = []DependencyConfig{{Name: "node1:18123", ProbeURL: "http://127.0.0.1:1"}}
	c.cfg.Units = []UnitConfig{{Name: "demo-app.service", DependsOn: []string{"node1:18123"}}}
	c.cfg.LookaroundSec = 1
	c.SetProbeFunc(func(_ context.Context, _ string, _ time.Duration) (int, error) {
		return 0, fmt.Errorf("conn refused")
	})

	symptoms := make(chan protocol.Symptom, 8)
	_, err := nc.SubscribeAll("mesh.symptoms.>", func(m *nats.Msg) {
		var s protocol.Symptom
		if json.Unmarshal(m.Data, &s) == nil {
			symptoms <- s
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	upstreamIncID := protocol.NewIncidentID()
	if err := nc.SetInhibit(protocol.Inhibit{
		IncidentID: upstreamIncID,
		Upstream:   "node1:18123",
		OwnerHost:  "node1",
		Reason:     "db down",
		TTLSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}

	// First tick: dependency symptom and inhibited audit must carry upstreamIncID.
	c.Tick(context.Background())

	select {
	case s := <-symptoms:
		if s.IncidentID != upstreamIncID {
			t.Fatalf("symptom IncidentID=%q, want upstream %q", s.IncidentID, upstreamIncID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dependency symptom")
	}
	select {
	case a := <-audits:
		if a.Event != "inhibited" || a.IncidentID != upstreamIncID {
			t.Fatalf("expected inhibited with %q, got %+v", upstreamIncID, a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inhibited audit")
	}

	// Second tick: unit recovers externally -> recovered audit must also join upstreamIncID.
	sys.mu.Lock()
	sys.state = "active"
	sys.mu.Unlock()
	c.Tick(context.Background())

	select {
	case a := <-audits:
		if a.Event != "recovered" || a.IncidentID != upstreamIncID {
			t.Fatalf("expected recovered with %q, got %+v", upstreamIncID, a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for recovered audit")
	}
}

func TestErrorVerdictDoesNotStoreAntibody(t *testing.T) {
	sys := &stubSys{state: "active"}
	c, _, _, audits := newDurabilityTestNode(t, sys, authority.Enforce)

	var mu sync.Mutex
	upserts := 0
	qdrant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/points"):
			mu.Lock()
			upserts++
			mu.Unlock()
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/points/search"):
			_, _ = w.Write([]byte(`{"result":[]}`))
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/embeddings":
			_, _ = w.Write([]byte(`{"data":[{"embedding":[0.1,0.2,0.3]}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer qdrant.Close()

	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"mock-local"}]}`))
	}))
	defer llm.Close()

	dir := t.TempDir()
	piStub := filepath.Join(dir, "pi")
	if err := os.WriteFile(piStub, []byte("#!/bin/sh\necho 'boom' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	c.mem = memory.New(memory.Config{
		Gate:       c.nc.Gate(),
		Enabled:    true,
		QdrantURL:  qdrant.URL,
		Collection: "rhizod_antibodies",
		EmbedURL:   qdrant.URL + "/v1/embeddings",
		EmbedModel: "test",
		VectorSize: 3,
	})
	c.brain = brain.New(brain.Config{
		Budget:       c.budget,
		Gate:         c.nc.Gate(),
		Enabled:      true,
		PiBin:        piStub,
		AgentHome:    filepath.Join(dir, "pi-home"),
		LocalBaseURL: llm.URL,
		LocalModel:   "auto",
		TimeoutSec:   10,
		CooldownSec:  1,
		MaxPerDay:    5,
	}, nil)

	incID := protocol.NewIncidentID()
	c.runBrainEscalation(context.Background(), UnitConfig{Name: "demo-db.service"}, incID, "probe timeout")

	mu.Lock()
	gotUpserts := upserts
	mu.Unlock()
	if gotUpserts != 0 {
		t.Fatalf("expected 0 Qdrant upserts for ERROR verdict, got %d", gotUpserts)
	}
	c.mu.Lock()
	watches := len(c.pendingDurability)
	c.mu.Unlock()
	if watches != 0 {
		t.Fatalf("expected 0 durability watches for ERROR verdict, got %d", watches)
	}

	select {
	case a := <-audits:
		if a.Event != "t2_recovered_external" || a.IncidentID != incID {
			t.Fatalf("expected t2_recovered_external audit, got %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for t2_recovered_external audit")
	}
}

func TestPassiveNode(t *testing.T) {
	for _, mode := range []authority.Mode{authority.Disabled, authority.Observe, authority.Shadow} {
		t.Run(string(mode), func(t *testing.T) {
			sys := &stubSys{state: "failed"}
			base, nc, updates, _ := newDurabilityTestNode(t, sys, mode)
			cfg := base.cfg
			cfg.Brain.Enabled = true
			cfg.GitOps.Enabled = true
			cfg.GitOps.PullEnabled = true
			cfg.GitOps.AutoPropose = true
			cfg.Units[0].Provides = []string{"upstream"}
			c := New(cfg, nc, sys, nil)
			if c.brain != nil || c.converger != nil {
				t.Fatal("active worker")
			}
			ctx := context.Background()
			c.Tick(ctx)
			if sys.state != "failed" {
				t.Fatal("restart")
			}
			if err := c.reflex.RestartAndVerify(ctx, "fixture", "", "", 0, false); err == nil {
				t.Fatal("adapter restart")
			}
			if err := nc.SetInhibit(protocol.Inhibit{Upstream: "upstream"}); err == nil {
				t.Fatal("inhibit")
			}
			js, err := nc.Conn().JetStream()
			if err != nil {
				t.Fatal(err)
			}
			kv, err := js.KeyValue(protocol.BucketLeases)
			if err != nil {
				t.Fatal(err)
			}
			if keys, _ := kv.Keys(); len(keys) > 0 {
				t.Fatal(keys)
			}
			// Seed an expired record externally. A read must leave the revision intact.
			key := protocol.KeyInhibit("node1", "upstream")
			rev, err := kv.Put(key, []byte("{}"))
			if err != nil {
				t.Fatal(err)
			}
			if _, active, err := nc.ActiveInhibit("upstream"); active || err != nil {
				t.Fatal(err)
			}
			if rec, err := kv.Get(key); err != nil || rec.Revision() != rev {
				t.Fatal("expired record modified")
			}
			sys.state = "active"
			c.pendingDurability[cfg.Units[0].Name] = &durabilityWatch{AntibodyID: "fixture"}
			c.Tick(ctx)
			if len(updates()) != 0 {
				t.Fatal("promotion")
			}
		})
	}
}
