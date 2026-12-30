package ambassador_test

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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/ambassador"
	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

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

func TestAmbassadorCoalescesMultiHostCascade(t *testing.T) {
	testCascade(t, authority.Enforce)
}
func TestNoNotification(t *testing.T) {
	testCascade(t, authority.Observe)
}
func testCascade(t *testing.T, mode authority.Mode) {
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caFile := filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", caDER)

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
		writePEM(t, cp, "CERTIFICATE", der)
		writePEM(t, kp, "EC PRIVATE KEY", kd)
		return cp, kp
	}
	bc, bk := mint(2, "broker.mesh.example")
	mc, mk := mint(3, "mgmt1.mesh.example")

	natsConf := filepath.Join(dir, "nats.conf")
	_ = os.WriteFile(natsConf, []byte(fmt.Sprintf(`
server_name: "amb-broker"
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
	defer srv.Shutdown()

	nc, err := nervous.Connect(nervous.Config{
		Gate: authority.New("ambassador", mode),
		URL:  srv.ClientURL(), CertFile: mc, KeyFile: mk, CAFile: caFile, Name: "amb-test", Control: controltest.New(t).Host()})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	var mu sync.Mutex
	var ntfyPosts []map[string]any
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		ntfyPosts = append(ntfyPosts, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	logFile := filepath.Join(dir, "digests.jsonl")
	metricsFile := filepath.Join(dir, "rhizod_ambassador.prom")
	qdrantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/points/scroll") {
			_, _ = w.Write([]byte(`{"result":{"points":[
				{"payload":{"outcome":"cured","status":"verified"}},
				{"payload":{"outcome":"cured","status":"legacy"}}
			]}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer qdrantSrv.Close()

	amb := ambassador.New(ambassador.Config{
		Host:              "ambassador",
		Hypervisor:        "hv2",
		OpikUIURL:         "https://opik.mesh.example",
		CoalesceWindowSec: 5,
		TerminalGraceSec:  1,
		NtfyURL:           ntfySrv.URL,
		NtfyTopic:         "rhizod",
		DigestLogFile:     logFile,
		MetricsFile:       metricsFile,
		HeartbeatSec:      30,
		QdrantURL:         qdrantSrv.URL,
		QdrantCollection:  "rhizod_antibodies",
	}, nc)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- amb.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)

	incID := protocol.NewIncidentID()
	_ = nc.PublishSymptom(protocol.Symptom{IncidentID: incID, Observer: "node1", Host: "node1", Unit: "demo-db.service", Dependency: "node1:18123", State: "failed", Code: "exit_1"})
	publisher, err := nervous.Connect(nervous.Config{
		Gate: authority.New("serve", authority.Enforce),
		URL:  srv.ClientURL(), CertFile: mc, KeyFile: mk, CAFile: caFile, Name: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	if err = publisher.SetInhibit(protocol.Inhibit{IncidentID: incID, Upstream: "node1:18123", OwnerHost: "node1", Reason: "db down", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	_ = nc.PublishAudit(protocol.AuditEvent{IncidentID: incID, Host: "node3", Event: "inhibited", Unit: "demo-app.service", Result: "inhibited"})
	_ = nc.PublishAudit(protocol.AuditEvent{IncidentID: incID, Host: "node1", Event: "t2_escalation_needed", Unit: "demo-db.service", Result: "failed"})
	_ = nc.PublishAudit(protocol.AuditEvent{IncidentID: incID, Host: "node1", Event: "t2_fixed", Unit: "demo-db.service", Result: "ok"})
	// From a host whose release does not filter what it sends.
	raw, _ := json.Marshal(protocol.AuditEvent{IncidentID: incID, Host: "mgmt1", Event: "proposal_merged", Result: "ok", Detail: "sha=abc123 password=s3cr3t99"})
	_ = nc.Conn().Publish(protocol.AuditSubject("mgmt1"), raw)
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	if mode != authority.Enforce {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if data, _ := os.ReadFile(logFile); len(data) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if data, _ := os.ReadFile(logFile); len(data) == 0 || len(ntfyPosts) != 0 {
			t.Fatal("expected a local digest only")
		}
		return
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(ntfyPosts)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Give brief margin to verify no duplicate posts arrive.
	time.Sleep(250 * time.Millisecond)

	mu.Lock()
	if len(ntfyPosts) != 1 {
		t.Fatalf("expected exactly 1 coalesced ntfy POST, got %d", len(ntfyPosts))
	}
	post := ntfyPosts[0]
	mu.Unlock()
	if post["click"] != "https://opik.mesh.example" || post["topic"] != "rhizod" {
		t.Fatalf("unexpected ntfy payload: %+v", post)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if sent := fmt.Sprint(post) + string(rawLog); strings.Contains(sent, "s3cr3t99") || !strings.Contains(sent, "[REDACTED:SECRET]") {
		t.Fatalf("notification or digest: %s", sent)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 JSONL digest line, got %d: %s", len(lines), string(rawLog))
	}
	var d ambassador.IncidentDigest
	if err := json.Unmarshal([]byte(lines[0]), &d); err != nil {
		t.Fatal(err)
	}
	if d.Outcome != "merged" {
		t.Fatalf("expected outcome=merged, got %q", d.Outcome)
	}
	if !slices.Equal(d.InhibitedHosts, []string{"node3"}) {
		t.Fatalf("expected inhibited_hosts=[node3], got %v", d.InhibitedHosts)
	}
	for _, want := range []string{"node1", "node3", "mgmt1"} {
		if !slices.Contains(d.Hosts, want) {
			t.Fatalf("expected host %q in digest hosts %v", want, d.Hosts)
		}
	}
	if d.OpikTraceURL != "https://opik.mesh.example" {
		t.Fatalf("unexpected opik_trace_url: %q", d.OpikTraceURL)
	}

	rawMetrics, err := os.ReadFile(metricsFile)
	if err != nil {
		t.Fatal(err)
	}
	ms := string(rawMetrics)
	for _, want := range []string{
		`rhizod_mesh_quorum_ok 1`,
		`rhizod_control_usable{role="ambassador"} 1`,
		`rhizod_mesh_replicas_online 1`,
		`rhizod_mesh_node_healthy{node="ambassador",hypervisor="hv2"} 1`,
		`rhizod_mesh_active_inhibits 0`,
		`rhizod_mesh_antibodies_total{outcome="cured",status="verified"} 1`,
		`rhizod_mesh_antibodies_total{outcome="cured",status="legacy"} 1`,
	} {
		if !strings.Contains(ms, want) {
			t.Fatalf("metrics missing %q:\n%s", want, ms)
		}
	}
}
