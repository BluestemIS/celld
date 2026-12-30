package perimeter_test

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
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/perimeter"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

type fakeProbe struct {
	pf     perimeter.PFStatus
	svcs   map[string]bool
	ifaces map[string]bool
	dnsOK  bool
}

func (f *fakeProbe) CheckPF(_ context.Context) (perimeter.PFStatus, error) { return f.pf, nil }
func (f *fakeProbe) CheckService(_ context.Context, name string) (bool, string) {
	if f.svcs[name] {
		return true, name + " is running"
	}
	return false, name + " is not running"
}
func (f *fakeProbe) CheckInterface(_ context.Context, iface string) (bool, string) {
	if f.ifaces[iface] {
		return true, "active"
	}
	return false, "no carrier"
}
func (f *fakeProbe) CheckDNS(_ context.Context, _, _ string) (bool, string) {
	if f.dnsOK {
		return true, "192.0.2.21"
	}
	return false, "i/o timeout"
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

func setupRestrictedBroker(t *testing.T) (string, string, map[string][2]string) {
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
	writePEM(t, caFile, "CERTIFICATE", caDER)

	certs := make(map[string][2]string)
	for i, cn := range []string{"broker.mesh.example", "firewall.mesh.example", "mgmt1.mesh.example"} {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: cn},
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
		certs[cn] = [2]string{cp, kp}
	}

	b := certs["broker.mesh.example"]
	natsConf := filepath.Join(dir, "nats.conf")
	conf := fmt.Sprintf(`
server_name: "fw-test-broker"
listen: "127.0.0.1:-1"
jetstream { store_dir: %q }
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  verify_and_map: true
}
authorization {
  users: [
    {
      user: "broker.mesh.example"
      permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } }
    },
    {
      user: "mgmt1.mesh.example"
      permissions: { publish: { allow: [">"] }, subscribe: { allow: [">"] } }
    },
    {
      user: "firewall.mesh.example"
      permissions: {
        publish: {
          allow: [
            "mesh.host.firewall.heartbeat",
            "mesh.symptoms.firewall.>",
            "mesh.audit.firewall",
            "$JS.API.INFO",
            "$JS.API.STREAM.INFO.>",
            "$JS.API.STREAM.MSG.GET.KV_mesh_state",
            "$JS.API.DIRECT.GET.KV_mesh_state.>",
            "$KV.mesh_state.hb.firewall",
            "_INBOX.>"
          ]
        }
        subscribe: {
          allow: ["_INBOX.>"]
        }
      }
    }
  ]
}
`, filepath.Join(dir, "js"), b[0], b[1], caFile)
	if err := os.WriteFile(natsConf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := broker.Start(natsConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Shutdown)
	return srv.ClientURL(), caFile, certs
}

func connectAs(t *testing.T, url, caFile string, cert [2]string, name string) *nervous.Client {
	t.Helper()
	nc, err := nervous.Connect(nervous.Config{URL: url, CertFile: cert[0], KeyFile: cert[1], CAFile: caFile, Name: name})
	if err != nil {
		t.Fatalf("connect %s: %v", name, err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func TestPerimeterHealthyAndMetrics(t *testing.T) {
	url, caFile, certs := setupRestrictedBroker(t)
	fwNC := connectAs(t, url, caFile, certs["firewall.mesh.example"], "firewall")
	monNC := connectAs(t, url, caFile, certs["mgmt1.mesh.example"], "mgmt1")

	metricsFile := filepath.Join(t.TempDir(), "rhizod_perimeter.prom")
	probe := &fakeProbe{
		pf:     perimeter.PFStatus{Enabled: true, States: 420, Detail: "enabled (states=420)"},
		svcs:   map[string]bool{"unbound": true, "nsd": true},
		ifaces: map[string]bool{"em1": true, "em0": true},
		dnsOK:  true,
	}
	s := perimeter.New(perimeter.Config{
		Host:         "firewall",
		MetricsFile:  metricsFile,
		CheckPF:      true,
		Services:     []string{"unbound", "nsd"},
		Interfaces:   []string{"em1", "em0"},
		DNSServer:    "192.0.2.1:53",
		DNSQueryName: "node1.mesh.example",
	}, fwNC, probe)

	snap := s.PollOnce(context.Background())
	if !snap.Healthy {
		t.Fatalf("expected healthy snapshot, got %+v", snap)
	}
	_ = fwNC.Conn().FlushTimeout(2 * time.Second)

	hbs, err := monNC.ListHeartbeats()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, hb := range hbs {
		if hb.Host == "firewall" && hb.Healthy {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected healthy firewall heartbeat in mesh_state KV, got %+v", hbs)
	}

	raw, err := os.ReadFile(metricsFile)
	if err != nil {
		t.Fatal(err)
	}
	ms := string(raw)
	for _, want := range []string{
		`rhizod_perimeter_up 1`,
		`rhizod_perimeter_pf_enabled 1`,
		`rhizod_perimeter_pf_states 420`,
		`rhizod_perimeter_service_running{service="unbound"} 1`,
		`rhizod_perimeter_iface_up{iface="em1"} 1`,
		`rhizod_perimeter_dns_ok 1`,
	} {
		if !strings.Contains(ms, want) {
			t.Fatalf("metrics missing %q:\n%s", want, ms)
		}
	}
}

// The sensor reports a pause switch that it cannot use.
func TestPerimeterReportsThePauseSwitch(t *testing.T) {
	url, caFile, certs := setupRestrictedBroker(t)
	good, bad := controltest.New(t).Host(), controltest.New(t).Host()
	bad.KeysFile += ".none"
	for want, sw := range map[string]control.Config{"1": good, "0": bad} {
		cert, file := certs["firewall.mesh.example"], filepath.Join(t.TempDir(), "p.prom")
		nc, err := nervous.Connect(nervous.Config{Gate: authority.New("perimeter", authority.Observe), URL: url, CertFile: cert[0], KeyFile: cert[1], CAFile: caFile, Control: sw})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		perimeter.New(perimeter.Config{Host: "firewall", MetricsFile: file}, nc, &fakeProbe{}).PollOnce(context.Background())
		text, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(text), `rhizod_control_usable{role="perimeter"} `+want+"\n") {
			t.Errorf("want %s: %v\n%s", want, err, text)
		}
	}
}

func TestPerimeterUnhealthyEmitsSymptom(t *testing.T) {
	url, caFile, certs := setupRestrictedBroker(t)
	fwNC := connectAs(t, url, caFile, certs["firewall.mesh.example"], "firewall")
	monNC := connectAs(t, url, caFile, certs["mgmt1.mesh.example"], "mgmt1")

	symptoms := make(chan protocol.Symptom, 8)
	_, err := monNC.SubscribeAll("mesh.symptoms.firewall.>", func(m *nats.Msg) {
		var sym protocol.Symptom
		if json.Unmarshal(m.Data, &sym) == nil {
			symptoms <- sym
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = monNC.Conn().FlushTimeout(2 * time.Second)

	probe := &fakeProbe{
		pf:     perimeter.PFStatus{Enabled: false, Detail: "disabled"},
		svcs:   map[string]bool{"unbound": false},
		ifaces: map[string]bool{"em1": true},
		dnsOK:  true,
	}
	s := perimeter.New(perimeter.Config{
		Host:               "firewall",
		CheckPF:            true,
		Services:           []string{"unbound"},
		Interfaces:         []string{"em1"},
		SymptomCooldownSec: 60,
	}, fwNC, probe)

	snap := s.PollOnce(context.Background())
	if snap.Healthy {
		t.Fatal("expected unhealthy snapshot")
	}
	_ = fwNC.Conn().FlushTimeout(2 * time.Second)

	var sawPF, sawUnbound bool
	deadline := time.After(2 * time.Second)
	for !(sawPF && sawUnbound) {
		select {
		case sym := <-symptoms:
			if sym.Unit == "pf" {
				sawPF = true
			}
			if sym.Unit == "unbound" {
				sawUnbound = true
			}
		case <-deadline:
			t.Fatalf("missing expected symptoms: pf=%v unbound=%v", sawPF, sawUnbound)
		}
	}
}

func TestPerimeterStrictReadOnlyNATSACL(t *testing.T) {
	url, caFile, certs := setupRestrictedBroker(t)
	// Use an enforcing test caller to exercise the actual broker ACL even
	// though the perimeter role also denies these writes locally.
	cert := certs["firewall.mesh.example"]
	fwNC, err := nervous.Connect(nervous.Config{
		Gate: authority.New("serve", authority.Enforce),
		URL:  url, CAFile: caFile, CertFile: cert[0], KeyFile: cert[1], Name: "firewall"})
	if err != nil {
		t.Fatal(err)
	}
	defer fwNC.Close()

	// Permitted operations MUST succeed.
	if err := fwNC.PublishHeartbeat(protocol.Heartbeat{Host: "firewall", Healthy: true}); err != nil {
		t.Fatalf("expected heartbeat allowed: %v", err)
	}
	if err := fwNC.PublishSymptom(protocol.Symptom{IncidentID: protocol.NewIncidentID(), Observer: "firewall", Host: "firewall", Unit: "pf", Dependency: "perimeter:pf", State: "unhealthy"}); err != nil {
		t.Fatalf("expected symptom allowed: %v", err)
	}
	if err := fwNC.Conn().FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}

	// Forbidden mutations MUST fail due to broker ACLs.
	if err := fwNC.WriteControl(control.KeyStop, []byte("{}"), 0); err == nil {
		t.Fatal("expected a write to the pause switch by firewall to be denied by NATS ACL")
	}
	if err := fwNC.SetInhibit(protocol.Inhibit{IncidentID: protocol.NewIncidentID(), Upstream: "node1:18123", OwnerHost: "firewall", TTLSeconds: 60}); err == nil {
		t.Fatal("expected firewall SetInhibit to be denied by NATS ACL")
	}
	if _, err := fwNC.WriteLease("host.node1", []byte("{}"), 0); err == nil {
		t.Fatal("expected a lease of the firewall to be denied by NATS ACL")
	}
}
