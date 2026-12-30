package broker_test

import (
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
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/nervous"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func makePKI(t *testing.T, dir string, hosts []string) (string, map[string][2]string) {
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
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caFile := filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", caDER)

	certs := make(map[string][2]string)
	for i, cn := range hosts {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
		keyDER, _ := x509.MarshalECPrivateKey(key)
		cp := filepath.Join(dir, cn+".crt")
		kp := filepath.Join(dir, cn+".key")
		writePEM(t, cp, "CERTIFICATE", der)
		writePEM(t, kp, "EC PRIVATE KEY", keyDER)
		certs[cn] = [2]string{cp, kp}
	}
	return caFile, certs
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

func TestThreeNodeQuorumFailover(t *testing.T) {
	dir := t.TempDir()
	hosts := []string{"node1.mesh.example", "node3.mesh.example", "node2.mesh.example", "mgmt1.mesh.example"}
	caFile, certs := makePKI(t, dir, hosts)

	nodes := []struct {
		name        string
		cn          string
		clientPort  int
		clusterPort int
	}{
		{"rhizod-node1", "node1.mesh.example", freePort(t), freePort(t)},
		{"rhizod-node3", "node3.mesh.example", freePort(t), freePort(t)},
		{"rhizod-node2", "node2.mesh.example", freePort(t), freePort(t)},
	}

	var routes, seedURLs []string
	for _, n := range nodes {
		routes = append(routes, fmt.Sprintf(`"nats-route://127.0.0.1:%d"`, n.clusterPort))
		seedURLs = append(seedURLs, fmt.Sprintf("tls://127.0.0.1:%d", n.clientPort))
	}

	confPaths := make([]string, len(nodes))
	servers := make([]*broker.Server, len(nodes))
	for i, n := range nodes {
		storeDir := filepath.Join(dir, "js-"+n.name)
		conf := fmt.Sprintf(`
server_name: %q
listen: "127.0.0.1:%d"
jetstream {
  store_dir: %q
  domain: "rhizod"
}
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  verify_and_map: true
}
cluster {
  name: "rhizod-mesh"
  listen: "127.0.0.1:%d"
  tls {
    cert_file: %q
    key_file: %q
    ca_file: %q
    verify: true
  }
  routes: [%s]
}
authorization {
  users: [
    { user: "node1.mesh.example", permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } } },
    { user: "node3.mesh.example", permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } } },
    { user: "node2.mesh.example", permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } } },
    { user: "mgmt1.mesh.example", permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } } }
  ]
}
`, n.name, n.clientPort, storeDir,
			certs[n.cn][0], certs[n.cn][1], caFile,
			n.clusterPort, certs[n.cn][0], certs[n.cn][1], caFile,
			strings.Join(routes, ", "))
		cp := filepath.Join(dir, n.name+".conf")
		if err := os.WriteFile(cp, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		confPaths[i] = cp
	}

	// Start all 3 brokers concurrently.
	for i := range nodes {
		srv, err := broker.StartWithReplicas(confPaths[i], 3)
		if err != nil {
			t.Fatalf("start %s: %v", nodes[i].name, err)
		}
		servers[i] = srv
	}
	defer func() {
		for _, s := range servers {
			if s != nil {
				s.Shutdown()
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for i, s := range servers {
		if err := s.WaitReady(ctx); err != nil {
			t.Fatalf("broker %s did not become ready: %v", nodes[i].name, err)
		}
	}

	// Connect client with all 3 seed URLs.
	sw := controltest.New(t)
	nc, err := nervous.Connect(nervous.Config{
		Control:  sw.Host(),
		Gate:     authority.New("execd", authority.Enforce),
		URL:      strings.Join(seedURLs, ","),
		CertFile: certs["mgmt1.mesh.example"][0],
		KeyFile:  certs["mgmt1.mesh.example"][1],
		CAFile:   caFile,
		Name:     "mgmt1-test",
	})
	if err != nil {
		t.Fatalf("connect mgmt1: %v", err)
	}
	defer nc.Close()

	// 1. Verify 3-node Raft placement (1 leader + 2 current replicas).
	st, err := nc.ClusterStatus()
	if err != nil {
		t.Fatalf("ClusterStatus: %v", err)
	}
	leader, _ := st["leader"].(string)
	reps, _ := st["replicas"].([]map[string]any)
	if leader == "" || len(reps) != 2 {
		t.Fatalf("expected 1 leader + 2 replicas, got %+v", st)
	}
	sw.Start(t, nc)

	// 2. Kill the current Raft leader (2/3 alive -> quorum intact).
	leaderIdx := 0
	for i, s := range servers {
		if s.Name() == leader {
			leaderIdx = i
			break
		}
	}
	servers[leaderIdx].Shutdown()
	servers[leaderIdx] = nil

	var okAfterOne bool
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if paused, _, err := nc.IsPaused(context.Background(), "node1"); err == nil && !paused {
			if _, lerr := lease.NewManager(nc, lease.Config{Owner: "node1", Dir: t.TempDir()}).Host("node1", "").Acquire(context.Background(), "test"); lerr == nil {
				okAfterOne = true
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !okAfterOne {
		t.Fatalf("expected 2/3 quorum to survive killing leader %s", leader)
	}

	// 3. Kill a 2nd broker (1/3 alive -> quorum lost -> fail-closed!).
	secondIdx := (leaderIdx + 1) % 3
	servers[secondIdx].Shutdown()
	servers[secondIdx] = nil
	time.Sleep(1500 * time.Millisecond)
	if paused, _, err := nc.IsPaused(context.Background(), "node1"); err == nil || !paused {
		t.Fatalf("expected fail-closed Safe Island Mode with 1/3 brokers alive, got paused=%v err=%v", paused, err)
	}

	// 4. Restart the 2nd broker (2/3 alive -> quorum restored!).
	restarted, err := broker.StartWithReplicas(confPaths[secondIdx], 3)
	if err != nil {
		t.Fatalf("restart broker %d: %v", secondIdx, err)
	}
	servers[secondIdx] = restarted
	var recovered bool
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if paused, _, err := nc.IsPaused(context.Background(), "node1"); err == nil && !paused {
			recovered = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("expected cluster to recover once 2/3 quorum was restored")
	}
}
