package nervous

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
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
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// testMesh is one broker with rules that can change.
type testMesh struct {
	dir, conf, url string
	srv            *broker.Server
}

func (m *testMesh) file(name string) string { return filepath.Join(m.dir, name) }

func startTestMesh(t *testing.T) *testMesh {
	t.Helper()
	m := &testMesh{dir: t.TempDir()}
	write := func(name, typ string, der []byte) {
		if err := os.WriteFile(m.file(name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var ca *x509.Certificate
	var caKey *ecdsa.PrivateKey
	for i, cn := range []string{"ca", "broker.lan", "node1.lan"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: i == 0, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, DNSNames: []string{cn, "localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		if i == 0 {
			ca, caKey = c, key
		}
		der, err := x509.CreateCertificate(rand.Reader, c, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(key)
		write(cn+".crt", "CERTIFICATE", der)
		write(cn+".key", "EC PRIVATE KEY", kd)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.url, m.conf = "tls://"+l.Addr().String(), m.file("nats.conf")
	l.Close()
	m.rules(t, "node1.lan", "ca.crt")
	if m.srv, err = broker.Start(m.conf); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.srv.Shutdown() })
	return m
}

// rules lets the broker accept user, besides itself, with a certificate of ca.
func (m *testMesh) rules(t *testing.T, user, ca string) {
	t.Helper()
	conf := fmt.Sprintf("server_name: b\nlisten: %q\njetstream { store_dir: %q }\ntls { cert_file: %q, key_file: %q, ca_file: %q, verify_and_map: true }\n"+
		"authorization { users: [ { user: \"broker.lan\" }, { user: %q } ] }\n",
		strings.TrimPrefix(m.url, "tls://"), m.file("js"), m.file("broker.lan.crt"), m.file("broker.lan.key"), m.file(ca), user)
	if err := os.WriteFile(m.conf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m *testMesh) connect(t *testing.T, sw control.Config) *Client {
	t.Helper()
	c, err := Connect(Config{Gate: authority.New("execd", authority.Observe), URL: m.url, CertFile: m.file("node1.lan.crt"), KeyFile: m.file("node1.lan.key"), CAFile: m.file("ca.crt"), Name: "node1", Control: sw})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

type logText struct {
	sync.Mutex
	b bytes.Buffer
}

func (l *logText) Write(p []byte) (int, error) { l.Lock(); defer l.Unlock(); return l.b.Write(p) }
func (l *logText) count(s string) int {
	l.Lock()
	defer l.Unlock()
	return strings.Count(l.b.String(), s)
}

func captureLog(t *testing.T) *logText {
	l := &logText{}
	old := log.Writer()
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(old) })
	return l
}

// Without IgnoreAuthErrorAbort the client gives up for good when a broker refuses its identity twice.
func TestReconnectAfterRefusal(t *testing.T) {
	soon, later := ReconnectWait, RefusedWait
	ReconnectWait, RefusedWait = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { ReconnectWait, RefusedWait = soon, later })
	for name, refuse := range map[string]func(*testing.T, *testMesh){
		"rules":       func(t *testing.T, m *testMesh) { m.rules(t, "somebody.else", "ca.crt") },
		"certificate": func(t *testing.T, m *testMesh) { m.rules(t, "node1.lan", "node1.lan.crt") }, // not the CA of the client
	} {
		t.Run(name, func(t *testing.T) {
			m := startTestMesh(t)
			c := m.connect(t, controltest.New(t).Host())
			out := captureLog(t)
			reload := func() {
				t.Helper()
				if err := m.srv.Reload(); err != nil {
					t.Fatal(err)
				}
			}
			refuse(t, m)
			reload()
			_ = c.nc.ForceReconnect()   // a new CA does not end connections by itself
			time.Sleep(7 * time.Second) // at least four attempts
			if c.Connected() {
				t.Fatal("the broker did not refuse the client")
			}
			if c.nc.IsClosed() {
				t.Fatalf("the client has given up: %v", c.nc.LastError())
			}
			if n := out.count("rhizod nats:"); n != 1 || out.count("refuses this client") != 1 {
				t.Errorf("logged %d times: %s", n, out.b.String())
			}
			m.rules(t, "node1.lan", "ca.crt")
			reload()
			for end := time.Now().Add(10 * time.Second); !c.Connected(); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("not connected again")
				}
			}
			if _, _, err := c.ReadControl(control.KeyStop); err != nil {
				t.Error(err)
			}
			if n := out.count("accepts this client again"); n != 1 {
				t.Errorf("logged %d times", n)
			}
		})
	}
}

// Only a refusal makes the client wait longer.
func TestReconnectDelay(t *testing.T) {
	r := &retry{lost: ReconnectWait, refusedFor: RefusedWait}
	short := func() bool { return r.delay(1) < RefusedWait }
	if !short() {
		t.Error("slow without a refusal")
	}
	r.refused.Store(true)
	if short() {
		t.Error("fast after a refusal")
	}
	if !short() {
		t.Error("one refusal slows down all further attempts")
	}
}

func TestControlUsable(t *testing.T) {
	m := startTestMesh(t)
	sw := controltest.New(t)
	good := sw.Host()
	out := captureLog(t)
	c := m.connect(t, good)
	usable := func(c *Client, want bool) {
		t.Helper()
		err := c.ControlUsable()
		n := 0
		if want {
			n = 1
		}
		if text := ControlMetrics("execd", err); (err == nil) != want || !strings.HasSuffix(text, fmt.Sprintf("rhizod_control_usable{role=\"execd\"} %d\n", n)) {
			t.Errorf("want %t: %v %s", want, err, text)
		}
	}
	usable(c, true)
	if _, err := os.Stat(good.SeenFile + ".lock"); err == nil {
		t.Error("looking has made a file")
	}
	if n := out.count("pause switch"); n != 0 {
		t.Errorf("%d lines about a good switch", n)
	}

	// Damaged after the start.
	if err := os.WriteFile(good.SeenFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	usable(c, false)

	// Damaged at the start: the process never reads it again, so a repair does not count.
	c = m.connect(t, good)
	usable(c, false)
	if n := out.count("the pause switch cannot be used"); n != 1 {
		t.Errorf("logged %d times", n)
	}
	if err := os.Remove(good.SeenFile); err != nil {
		t.Fatal(err)
	}
	usable(c, false)
	if paused, _, err := c.IsPaused(t.Context(), "node1"); !paused || err == nil {
		t.Error("not paused without a switch")
	}

	// A private key in the wrong file must not get into the log.
	const secret = "c2VjcmV0LXNlZWQtdGhhdC1ub2JvZHktbWF5LXNlZQ"
	bad := sw.Host()
	bad.KeysFile = m.file("keys.yaml")
	if err := os.WriteFile(bad.KeysFile, []byte("release: ["+secret+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	usable(m.connect(t, bad), false)
	bad.KeysFile = m.file("none.yaml")
	usable(m.connect(t, bad), false)
	if n := out.count("the pause switch cannot be used"); n != 3 || out.count(secret) != 0 {
		t.Errorf("logged %d times, secret %d times", n, out.count(secret))
	}

	if os.Getuid() == 0 {
		t.Skip("root may write everywhere")
	}
	dir := m.file("ro")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	ro := sw.Host()
	ro.SeenFile = filepath.Join(dir, "control.json")
	usable(m.connect(t, ro), false)
}

// A heartbeat that cannot be read must not look like a host that does not exist. The others are listed all the same.
func TestUnreadableHeartbeatIsAnError(t *testing.T) {
	m := startTestMesh(t)
	sw := controltest.New(t)
	c := m.connect(t, sw.Host())
	sw.Start(t, c)
	for _, h := range []string{"node1", "hv1"} {
		if err := c.PublishHeartbeat(protocol.Heartbeat{Host: h, Healthy: true}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(want int, says string) {
		t.Helper()
		l, err := c.ListHeartbeats()
		if len(l) != want || (err == nil) != (says == "") || err != nil && !strings.Contains(err.Error(), says) {
			t.Errorf("%d heartbeats, %v; want %d, %q", len(l), err, want, says)
		}
	}
	list(2, "")
	if _, err := c.state.Put(protocol.KeyHeartbeat("hv1"), []byte("{")); err != nil {
		t.Fatal(err)
	}
	list(1, "decode hb.hv1")
	if _, err := c.state.Put(protocol.KeyHeartbeat("hv1"), []byte(`{"host":"node1"}`)); err != nil {
		t.Fatal(err)
	}
	list(1, "hb.hv1")
	if err := c.state.Delete(protocol.KeyHeartbeat("hv1")); err != nil {
		t.Fatal(err)
	}
	list(1, "") // a host that was taken out
}
