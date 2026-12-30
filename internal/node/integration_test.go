package node_test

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
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/node"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/executor/exectest"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

type fakeSystemd struct {
	mu       sync.Mutex
	states   map[string]string
	restarts map[string]int
	failFix  map[string]bool
}

func newFakeSystemd() *fakeSystemd {
	return &fakeSystemd{
		states:   make(map[string]string),
		restarts: make(map[string]int),
		failFix:  make(map[string]bool),
	}
}

func (f *fakeSystemd) IsActive(_ context.Context, unit string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.states[unit]; ok {
		return s, nil
	}
	return "inactive", nil
}

func (f *fakeSystemd) Restart(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarts[unit]++
	if f.failFix[unit] {
		f.states[unit] = "failed"
		return fmt.Errorf("config broken")
	}
	f.states[unit] = "active"
	return nil
}

func (f *fakeSystemd) setState(unit, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[unit] = state
}

func (f *fakeSystemd) setFailFix(unit string, fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failFix[unit] = fail
}

func (f *fakeSystemd) getRestarts(unit string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.restarts[unit]
}

type pki struct {
	caFile string
	certs  map[string][2]string // name -> [certPath, keyPath]
}

func generateTestPKI(t *testing.T, dir string, hosts []string) pki {
	t.Helper()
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

	out := pki{caFile: caFile, certs: make(map[string][2]string)}
	for i, cn := range hosts {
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
		certPath := filepath.Join(dir, cn+".crt")
		keyPath := filepath.Join(dir, cn+".key")
		writePEM(t, certPath, "CERTIFICATE", der)
		writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
		out.certs[cn] = [2]string{certPath, keyPath}
	}
	return out
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func writeNATSConf(t *testing.T, dir string, p pki) string {
	t.Helper()
	storeDir := filepath.Join(dir, "js")
	conf := fmt.Sprintf(`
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
authorization {
  users: [
    {
      user: "node1.mesh.example"
      permissions: {
        publish: {
          allow: [
            "mesh.host.node1.>",
            "mesh.symptoms.node1.>",
            "mesh.inhibit.node1.>",
            "mesh.audit.node1",
            "mesh.proposals.node1.>",
            "$JS.API.INFO",
            "$JS.API.STREAM.>",
            "$JS.API.CONSUMER.>",
            "$JS.API.DIRECT.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
        subscribe: {
          allow: [
            "mesh.>",
            "$JS.API.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
      }
    },
    {
      user: "node3.mesh.example"
      permissions: {
        publish: {
          allow: [
            "mesh.host.node3.>",
            "mesh.symptoms.node3.>",
            "mesh.inhibit.node3.>",
            "mesh.audit.node3",
            "mesh.proposals.node3.>",
            "$JS.API.INFO",
            "$JS.API.STREAM.>",
            "$JS.API.CONSUMER.>",
            "$JS.API.DIRECT.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
        subscribe: {
          allow: [
            "mesh.>",
            "$JS.API.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
      }
    },
    {
      user: "mgmt1.mesh.example"
      permissions: {
        publish: {
          allow: [
            "mesh.>",
            "$JS.API.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
        subscribe: {
          allow: [
            "mesh.>",
            "$JS.API.>",
            "$KV.mesh_leases.>",
            "$KV.mesh_state.>",
            "_INBOX.>"
          ]
        }
      }
    }
  ]
}
`, storeDir, p.certs["node1.mesh.example"][0], p.certs["node1.mesh.example"][1], p.caFile)
	path := filepath.Join(dir, "nats.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMeshIntegration(t *testing.T) {
	dir := t.TempDir()
	p := generateTestPKI(t, dir, []string{"node1.mesh.example", "node3.mesh.example", "mgmt1.mesh.example"})
	confPath := writeNATSConf(t, dir, p)

	srv, err := broker.Start(confPath)
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer srv.Shutdown()

	url := srv.ClientURL()
	sw := controltest.New(t)
	connect := func(cn string) *nervous.Client {
		t.Helper()
		c, err := nervous.Connect(nervous.Config{
			Gate:     authority.New("serve", authority.Enforce),
			URL:      url,
			CertFile: p.certs[cn][0],
			KeyFile:  p.certs[cn][1],
			CAFile:   p.caFile,
			Name:     cn,
			Control:  sw.Host(),
		})
		if err != nil {
			t.Fatalf("connect %s: %v", cn, err)
		}
		return c
	}

	node1NC := connect("node1.mesh.example")
	defer node1NC.Close()
	node3NC := connect("node3.mesh.example")
	defer node3NC.Close()
	monNC := connect("mgmt1.mesh.example")
	defer monNC.Close()
	sw.Start(t, monNC)

	// Collect audit events on mgmt1.
	var auditMu sync.Mutex
	var audits []protocol.AuditEvent
	sub, err := monNC.SubscribeAll("mesh.audit.>", func(m *nats.Msg) {
		var ev protocol.AuditEvent
		if json.Unmarshal(m.Data, &ev) == nil {
			auditMu.Lock()
			audits = append(audits, ev)
			auditMu.Unlock()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	// 1. mTLS ACL enforcement: node1 cannot publish as node3.
	errCh := make(chan error, 1)
	node1NC.Conn().SetErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
		select {
		case errCh <- err:
		default:
		}
	})
	_ = node1NC.Conn().Publish("mesh.host.node3.heartbeat", []byte(`{}`))
	_ = node1NC.Conn().Flush()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected permissions error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected mTLS ACL violation for cross-host publish")
	}

	// Setup node1 and node3 nodes with mock systemd runners.
	node1Sys := newFakeSystemd()
	node3Sys := newFakeSystemd()
	node1Sys.setState("demo-db.service", "active")
	node3Sys.setState("demo-app.service", "active")

	execConn := func(cn string) *nervous.Client {
		c, err := nervous.Connect(nervous.Config{Gate: authority.New("execd", authority.Enforce), URL: url, CertFile: p.certs[cn][0], KeyFile: p.certs[cn][1], CAFile: p.caFile, Name: "execd-" + cn, Control: sw.Host()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	hands := func(host, hv, unit, budget string, nc *nervous.Client, sys *fakeSystemd) executor.Caller {
		return exectest.Start(t, executor.Config{Host: host, Hypervisor: hv, BudgetFile: filepath.Join(dir, budget), CooldownSec: 1, MaxPerHour: 20,
			AllowUnits: []executor.UnitPolicy{{Name: unit}}}, nc, sys, nil)
	}
	node1Daemon := node.New(node.Config{
		BudgetFile:      filepath.Join(dir, "budget-node1.json"),
		Host:            "node1",
		Hypervisor:      "hv1",
		MetricsFile:     filepath.Join(dir, "node1.prom"),
		PollIntervalSec: 1,
		LookaroundSec:   1,
		InhibitTTLSec:   60,
		CooldownSec:     1,
		MaxPerHour:      20,
		VerifyWaitSec:   1,
		Units:           []node.UnitConfig{{Name: "demo-db.service", Provides: []string{"node1:18123"}}},
	}, node1NC, node1Sys, hands("node1", "hv1", "demo-db.service", "budget-node1.json", execConn("node1.mesh.example"), node1Sys))

	node3Daemon := node.New(node.Config{
		BudgetFile:      filepath.Join(dir, "budget-node3.json"),
		Host:            "node3",
		Hypervisor:      "hv2",
		MetricsFile:     filepath.Join(dir, "node3.prom"),
		PollIntervalSec: 1,
		LookaroundSec:   1,
		InhibitTTLSec:   60,
		CooldownSec:     1,
		MaxPerHour:      20,
		VerifyWaitSec:   1,
		Units: []node.UnitConfig{{
			Name:      "demo-app.service",
			ProbeURL:  "http://mock-app/healthz",
			DependsOn: []string{"node1:18123"},
		}},
		Dependencies: []node.DependencyConfig{{Name: "node1:18123", ProbeURL: "http://mock-db/healthz"}},
	}, node3NC, node3Sys, hands("node3", "hv2", "demo-app.service", "budget-node3.json", execConn("node3.mesh.example"), node3Sys))

	dbUp := true
	node3Daemon.SetProbeFunc(func(_ context.Context, _ string, _ time.Duration) (int, error) {
		if dbUp {
			return 200, nil
		}
		return 503, fmt.Errorf("upstream down")
	})

	ctx := context.Background()

	// 2. T1 Reflex: kill demo-db -> node1 restarts it automatically.
	node1Sys.setState("demo-db.service", "failed")
	node1Daemon.Tick(ctx)
	if node1Sys.getRestarts("demo-db.service") != 1 {
		t.Fatalf("expected 1 restart of demo-db, got %d", node1Sys.getRestarts("demo-db.service"))
	}
	if st, _ := node1Sys.IsActive(ctx, "demo-db.service"); st != "active" {
		t.Fatalf("expected demo-db active after reflex, got %s", st)
	}

	// 3. Lateral Inhibition: break demo-db persistently -> node3 stands down (0 restarts!).
	time.Sleep(1100 * time.Millisecond)
	dbUp = false
	node1Sys.setFailFix("demo-db.service", true)
	node1Sys.setState("demo-db.service", "failed")
	node1Daemon.Tick(ctx)
	if _, ok, _ := node3NC.ActiveInhibit("node1:18123"); !ok {
		t.Fatal("expected active inhibit beacon for node1:18123")
	}
	node3Daemon.Tick(ctx)
	if node3Sys.getRestarts("demo-app.service") != 0 {
		t.Fatalf("expected 0 restarts of demo-app under lateral inhibition, got %d", node3Sys.getRestarts("demo-app.service"))
	}

	// 4. Kill-switch: mgmt1 pauses fleet -> node1 refuses to restart.
	if err := sw.Pause(monNC, control.All); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	restartsBefore := node1Sys.getRestarts("demo-db.service")
	node1Sys.setFailFix("demo-db.service", false)
	node1Sys.setState("demo-db.service", "failed")
	node1Daemon.Tick(ctx)
	if node1Sys.getRestarts("demo-db.service") != restartsBefore {
		t.Fatalf("expected node1 not to restart while paused")
	}

	// Unpause -> recovers cleanly.
	if err := sw.Release(monNC, control.All); err != nil {
		t.Fatal(err)
	}
	node1Daemon.Tick(ctx)
	if st, _ := node1Sys.IsActive(ctx, "demo-db.service"); st != "active" {
		t.Fatalf("expected node1 to recover after unpause, got %s", st)
	}
	if _, ok, _ := node3NC.ActiveInhibit("node1:18123"); ok {
		t.Fatal("expected inhibit beacon cleared after recovery")
	}

	// 5. Partition / Safe Island Mode: broker stops -> node1 refuses to restart.
	srv.Shutdown()
	time.Sleep(1100 * time.Millisecond)
	restartsBefore = node1Sys.getRestarts("demo-db.service")
	node1Sys.setState("demo-db.service", "failed")
	node1Daemon.Tick(ctx)
	if node1Sys.getRestarts("demo-db.service") != restartsBefore {
		t.Fatalf("expected node1 to fail closed (Safe Island Mode) when broker is down")
	}

	// Verify audit events were captured.
	auditMu.Lock()
	defer auditMu.Unlock()
	var sawReflexOK, sawInhibited, sawPaused bool
	for _, ev := range audits {
		switch ev.Event {
		case "reflex_ok":
			sawReflexOK = true
		case "inhibited":
			sawInhibited = true
		case "paused_skip":
			sawPaused = true
		}
	}
	if !sawReflexOK || !sawInhibited || !sawPaused {
		t.Fatalf("missing expected audit events: reflex_ok=%v inhibited=%v paused_skip=%v (all=%+v)",
			sawReflexOK, sawInhibited, sawPaused, audits)
	}
}
