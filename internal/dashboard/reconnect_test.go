package dashboard

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/nervous"
)

// The dashboard gave up for good after two refusals by the same broker, for example while the rules were changed.
func TestReconnectAfterRefusal(t *testing.T) {
	soon, later := nervous.ReconnectWait, nervous.RefusedWait
	nervous.ReconnectWait, nervous.RefusedWait = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { nervous.ReconnectWait, nervous.RefusedWait = soon, later })

	dir := t.TempDir()
	caKey, caCert, caPEM := mustSelfSignedCA(t)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey := mustLeafCert(t, dir, "broker", caCert, caKey, "localhost")
	cert, key := mustLeafCert(t, dir, "dash", caCert, caKey, "dash.lan")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, conf := l.Addr().String(), filepath.Join(dir, "nats.conf")
	l.Close()
	rules := func(user string) {
		t.Helper()
		text := fmt.Sprintf("server_name: b\nlisten: %q\njetstream { store_dir: %q }\ntls { cert_file: %q, key_file: %q, ca_file: %q, verify_and_map: true }\n"+
			"authorization { users: [ { user: \"localhost\" }, { user: %q } ] }\n", addr, filepath.Join(dir, "js"), srvCert, srvKey, ca, user)
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rules("dash.lan")
	b, err := broker.Start(conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Shutdown)

	c := NewCollector(Config{NATS: nervous.Config{URL: "tls://" + addr, CertFile: cert, KeyFile: key, CAFile: ca, Name: "dash"}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.runNATS(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	connected := func(want bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); c.Snapshot().NATSConnected != want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("connected is not %t: %s", want, c.Snapshot().NATSError)
			}
		}
	}
	connected(true)
	rules("somebody.else")
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	connected(false)
	time.Sleep(6 * time.Second) // several attempts
	rules("dash.lan")
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	connected(true)
}
