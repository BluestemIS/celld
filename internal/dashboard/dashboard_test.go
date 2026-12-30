package dashboard

import (
	"bufio"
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
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

func TestIncidentCoalescingAndProposalJoin(t *testing.T) {
	c := NewCollector(Config{OpikUIURL: "https://opik.mesh.example"})
	incID := protocol.NewIncidentID()
	propID := protocol.NewIncidentID()
	now := time.Now().UTC()

	sym, _ := json.Marshal(protocol.Symptom{
		IncidentID: incID,
		Observer:   "node3",
		Host:       "node1",
		Unit:       "demo-app.service",
		Dependency: "node1:18123",
		State:      "unhealthy",
		Code:       "conn_refused",
		Timestamp:  now,
	})
	c.IngestMessage(protocol.SymptomSubject("node1", "node1:18123"), sym, now)

	inh, _ := json.Marshal(protocol.Inhibit{
		IncidentID: incID,
		Upstream:   "node1:18123",
		OwnerHost:  "node1",
		Reason:     "restarting db",
		TTLSeconds: 120,
		ExpiresAt:  now.Add(2 * time.Minute),
		Timestamp:  now.Add(1 * time.Second),
	})
	c.IngestMessage(protocol.InhibitSubject("node1", "node1:18123"), inh, now.Add(1*time.Second))

	audInh, _ := json.Marshal(protocol.AuditEvent{
		Timestamp:  now.Add(2 * time.Second),
		Host:       "node3",
		Event:      "inhibited",
		IncidentID: incID,
		Unit:       "demo-app.service",
		Result:     "skipped",
	})
	c.IngestMessage(protocol.AuditSubject("node3"), audInh, now.Add(2*time.Second))

	prop := gitops.Proposal{
		ProposalID:     propID,
		IncidentID:     incID,
		Host:           "node1",
		Hypervisor:     "hv1",
		Files:          []string{"hosts/node1/db.conf"},
		Diff:           "--- a/hosts/node1/db.conf\n+++ b/hosts/node1/db.conf\n-BROKEN_FLAG=1\n+BROKEN_FLAG=0\n",
		SymptomSummary: "cleared broken flag",
		Timestamp:      now.Add(3 * time.Second),
	}
	pb, _ := json.Marshal(prop)
	c.IngestMessage(gitops.SubmitSubject("node1"), pb, now.Add(3*time.Second))

	verdict := gitops.PeerVerdict{
		ProposalID:         propID,
		IncidentID:         incID,
		ReviewerHost:       "node3",
		ReviewerHypervisor: "hv2",
		Decision:           "APPROVE",
		Critique:           "minimal fix",
		Timestamp:          now.Add(4 * time.Second),
	}
	vb, _ := json.Marshal(verdict)
	c.IngestMessage(gitops.VerdictSubject("node3"), vb, now.Add(4*time.Second))

	res := gitops.ProposalResult{
		ProposalID:   propID,
		IncidentID:   incID,
		Host:         "node1",
		Status:       "merged",
		CommitSHA:    "1621f8bdeadbeef",
		Files:        []string{"hosts/node1/db.conf"},
		PeerReviewer: "node3",
		Timestamp:    now.Add(5 * time.Second),
	}
	rb, _ := json.Marshal(res)
	c.IngestMessage(gitops.ResultSubject(propID), rb, now.Add(5*time.Second))

	// Heartbeats must be ignored by stream buffer.
	if hbEv := c.IngestMessage(protocol.HeartbeatSubject("node1"), []byte(`{"host":"node1"}`), now); hbEv != nil {
		t.Fatalf("expected heartbeat to be skipped from event buffer, got %+v", hbEv)
	}

	detail, ok := c.IncidentDetail(incID)
	if !ok {
		t.Fatalf("incident %s not found", incID)
	}
	if detail.Outcome != "merged" {
		t.Fatalf("outcome=%q, want merged", detail.Outcome)
	}
	if len(detail.InhibitedHosts) != 1 || detail.InhibitedHosts[0] != "node3" {
		t.Fatalf("inhibited_hosts=%v, want [node3]", detail.InhibitedHosts)
	}
	if !detail.HasDiff || detail.CommitSHA != "1621f8bdeadbeef" {
		t.Fatalf("expected diff & commit SHA, got hasDiff=%v sha=%q", detail.HasDiff, detail.CommitSHA)
	}
	if len(detail.Proposals) != 1 || detail.Proposals[0].Decision != "APPROVE" {
		t.Fatalf("unexpected proposals: %+v", detail.Proposals)
	}
}

func TestParsePrometheusInstantAndRange(t *testing.T) {
	instantJSON := []byte(`{
		"status":"success",
		"data":{
			"result":[
				{"metric":{"__name__":"rhizod_unit_healthy","instance":"node1","unit":"demo-db.service"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_warden_up","instance":"hv1"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_warden_zpool_healthy","instance":"hv1"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_warden_oci_running","instance":"hv1","exported_instance":"rhizodash"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_warden_oci_healthy","instance":"hv1","exported_instance":"rhizodash"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_warden_replica_running","instance":"hv1","exported_instance":"backup-node1"},"value":[1700000000,"0"]},
				{"metric":{"__name__":"rhizod_perimeter_up","instance":"firewall"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_perimeter_pf_enabled","instance":"firewall"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_perimeter_pf_states","instance":"firewall"},"value":[1700000000,"242"]},
				{"metric":{"__name__":"rhizod_perimeter_dns_ok","instance":"firewall"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_perimeter_iface_up","instance":"firewall","iface":"em1"},"value":[1700000000,"1"]},
				{"metric":{"__name__":"rhizod_perimeter_service_running","instance":"firewall","service":"unbound"},"value":[1700000000,"1"]}
			]
		}
	}`)
	ps, err := ParsePrometheusInstant(instantJSON)
	if err != nil {
		t.Fatalf("ParsePrometheusInstant: %v", err)
	}
	if len(ps.units) != 1 || ps.units[0].Unit != "demo-db.service" || !ps.units[0].Healthy {
		t.Fatalf("unexpected units: %+v", ps.units)
	}
	if len(ps.wardens) != 1 || len(ps.wardens[0].OCIApps) != 1 || ps.wardens[0].OCIApps[0].Name != "rhizodash" {
		t.Fatalf("unexpected wardens: %+v", ps.wardens)
	}
	if len(ps.wardens[0].Replicas) != 1 || ps.wardens[0].ReplicasRunning != 0 {
		t.Fatalf("unexpected replicas: %+v", ps.wardens[0].Replicas)
	}
	if !ps.perimeter.PFEnabled || ps.perimeter.PFStates != 242 || !ps.perimeter.DNSOK {
		t.Fatalf("unexpected perimeter: %+v", ps.perimeter)
	}

	rangeJSON := []byte(`{"status":"success","data":{"result":[{"values":[[1700000000,"120"],[1700000120,"155.5"]]}]}}`)
	pts, err := ParsePrometheusRange(rangeJSON)
	if err != nil || len(pts) != 2 || pts[1].Value != 155.5 {
		t.Fatalf("unexpected range pts: %+v err=%v", pts, err)
	}
}

func TestParseQdrantScroll(t *testing.T) {
	raw := []byte(`{
		"result":{
			"points":[
				{"id":"ab-1","payload":{"incident_id":"inc-1","host":"node1","unit":"demo-db.service","outcome":"cured","status":"verified","ts":"2026-12-22T22:00:00Z"}},
				{"id":"ab-2","payload":{"incident_id":"inc-2","host":"node1","unit":"demo-db.service","outcome":"cured","ts":"2026-12-22T21:00:00Z"}}
			]
		}
	}`)
	abs, err := ParseQdrantScroll(raw)
	if err != nil {
		t.Fatalf("ParseQdrantScroll: %v", err)
	}
	if len(abs) != 2 || abs[0].ID != "ab-1" || abs[1].Status != "legacy" {
		t.Fatalf("unexpected antibodies: %+v", abs)
	}
}

func TestHTTPHandlersAndSSE(t *testing.T) {
	srv := New(Config{Version: "test"})
	incID := protocol.NewIncidentID()
	ev, _ := json.Marshal(protocol.AuditEvent{
		Timestamp:  time.Now().UTC(),
		Host:       "node1",
		Event:      "t2_fixed",
		IncidentID: incID,
		Unit:       "demo-db.service",
		Result:     "ok",
	})
	srv.Collector().IngestMessage(protocol.AuditSubject("node1"), ev, time.Now().UTC())

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Healthz
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /healthz failed: %v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Snapshot
	resp, err = http.Get(ts.URL + "/api/snapshot")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/snapshot failed: %v", err)
	}
	var snap Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	_ = resp.Body.Close()
	if snap.Build.Version != "test" || len(snap.Incidents) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap.Counts)
	}

	// Incident detail + 404
	resp, err = http.Get(ts.URL + "/api/incidents/" + incID)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET incident failed: %v", err)
	}
	_ = resp.Body.Close()
	resp, err = http.Get(ts.URL + "/api/incidents/nonexistent")
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("expected 404 for unknown incident, got %v", resp)
	}
	_ = resp.Body.Close()

	// Static index
	resp, err = http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET / failed: %v", err)
	}
	_ = resp.Body.Close()

	// SSE initial snapshot
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/stream failed: %v", err)
	}
	defer sseResp.Body.Close()
	sc := bufio.NewScanner(sseResp.Body)
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "event: snapshot") {
		t.Fatalf("expected initial SSE snapshot event, got %q err=%v", sc.Text(), sc.Err())
	}
}

func TestReadOnlyNATSACL(t *testing.T) {
	dir := t.TempDir()
	caKey, caCert, caPEM := mustSelfSignedCA(t)
	caPath := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caPath, caPEM, 0o644)

	srvCert, srvKey := mustLeafCert(t, dir, "broker", caCert, caKey, "localhost")
	admCert, admKey := mustLeafCert(t, dir, "admin", caCert, caKey, "mgmt1.mesh.example")
	roCert, roKey := mustLeafCert(t, dir, "dash", caCert, caKey, "rhizodash.mesh.example")

	natsConf := filepath.Join(dir, "nats.conf")
	jsDir := filepath.Join(dir, "js")
	confText := fmt.Sprintf(`
server_name: "rhizod-test"
listen: "127.0.0.1:-1"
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
authorization {
  users: [
    {
      user: "localhost"
      permissions: {
        publish: { allow: ["mesh.>", "$JS.API.>", "$KV.mesh_leases.>", "$KV.mesh_state.>", "_INBOX.>"] }
        subscribe: { allow: ["mesh.>", "$JS.API.>", "$KV.mesh_leases.>", "$KV.mesh_state.>", "_INBOX.>"] }
      }
    },
    {
      user: "mgmt1.mesh.example"
      permissions: {
        publish: { allow: ["mesh.>", "$JS.API.>", "$KV.mesh_leases.>", "$KV.mesh_state.>", "_INBOX.>"] }
        subscribe: { allow: ["mesh.>", "$JS.API.>", "$KV.mesh_leases.>", "$KV.mesh_state.>", "_INBOX.>"] }
      }
    },
    {
      user: "rhizodash.mesh.example"
      permissions: {
        publish: {
          allow: [
            "$JS.API.INFO",
            "$JS.API.STREAM.INFO.>",
            "$JS.API.STREAM.MSG.GET.>",
            "$JS.API.DIRECT.GET.>",
            "$JS.API.CONSUMER.CREATE.>",
            "$JS.API.CONSUMER.DELETE.>",
            "$JS.API.CONSUMER.INFO.>",
            "$JS.API.CONSUMER.MSG.NEXT.>",
            "_INBOX.>"
          ]
        }
        subscribe: {
          allow: ["mesh.>", "$JS.API.>", "$KV.mesh_leases.>", "$KV.mesh_state.>", "_INBOX.>"]
        }
      }
    }
  ]
}
`, jsDir, srvCert, srvKey, caPath)
	if err := os.WriteFile(natsConf, []byte(confText), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := broker.Start(natsConf)
	if err != nil {
		t.Fatalf("start embedded broker: %v", err)
	}
	defer b.Shutdown()

	adm, err := nervous.Connect(nervous.Config{
		URL:      b.ClientURL(),
		CertFile: admCert,
		KeyFile:  admKey,
		CAFile:   caPath,
		Name:     "admin-test",
	})
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer adm.Close()

	_ = adm.PublishHeartbeat(protocol.Heartbeat{
		Host:       "node1",
		Hypervisor: "hv1",
		Healthy:    true,
		Timestamp:  time.Now().UTC(),
	})
	_ = adm.PublishAudit(protocol.AuditEvent{
		Host:       "node1",
		Event:      "reflex_ok",
		IncidentID: protocol.NewIncidentID(),
		Unit:       "demo-db.service",
		Result:     "ok",
	})
	_ = adm.Conn().FlushTimeout(2 * time.Second)

	// Start read-only collector with rhizodash.mesh.example cert.
	c := NewCollector(Config{
		NATS: nervous.Config{
			URL:      b.ClientURL(),
			CertFile: roCert,
			KeyFile:  roKey,
			CAFile:   caPath,
			Name:     "rhizodash-test",
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.runNATS(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := c.Snapshot()
		if snap.NATSConnected && snap.Counts.TotalNodes >= 1 && snap.Counts.EventsBuffered >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	snap := c.Snapshot()
	if !snap.NATSConnected {
		t.Fatalf("expected read-only collector to connect, err=%s", snap.NATSError)
	}
	if snap.Counts.TotalNodes != 1 || snap.Counts.EventsBuffered < 1 {
		t.Fatalf("expected replayed node and event, got nodes=%d events=%d err=%s",
			snap.Counts.TotalNodes, snap.Counts.EventsBuffered, snap.NATSError)
	}

	if !snap.PausedGlobal || !strings.Contains(snap.PauseReason, "missing") {
		t.Fatalf("a mesh without a pause switch must show as paused: %v %q", snap.PausedGlobal, snap.PauseReason)
	}

	// Verify read-only ACL rejects mutations.
	roTLS, err := buildReadOnlyTLSConfig(roCert, roKey, caPath)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 4)
	roConn, err := nats.Connect(b.ClientURL(), nats.Secure(roTLS), nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, e error) {
		errCh <- e
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer roConn.Close()
	roJS, _ := roConn.JetStream()
	kv, err := roJS.KeyValue(protocol.BucketState)
	if err != nil {
		t.Fatalf("open read-only kv: %v", err)
	}
	if _, err := kv.Put(control.KeyStop, []byte(`{"paused":true}`)); err == nil {
		t.Fatalf("expected KV Put to be denied by read-only ACL")
	}
}

func mustSelfSignedCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return key, cert, caPEM
}

func mustLeafCert(t *testing.T, dir, prefix string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+".crt")
	keyPath := filepath.Join(dir, prefix+".key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestBlindPerimeterIsNotADisabledFirewall(t *testing.T) {
	for val, unknown := range map[string]bool{"0": true, "1": false} {
		ps, err := ParsePrometheusInstant([]byte(`{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"__name__":"rhizod_perimeter_pf_known","instance":"firewall"},"value":[1700000000,"` + val + `"]}]}}`))
		if err != nil || ps.perimeter.PFUnknown != unknown {
			t.Fatalf("known=%s: %+v err=%v", val, ps.perimeter, err)
		}
	}
}
