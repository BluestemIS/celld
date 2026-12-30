package main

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

	"github.com/BluestemIS/rhizod/internal/broker"
	"golang.org/x/sys/unix"
)

// The settings of the Steward and the reviewer lead to a file with metrics while they only observe.
func TestStewardAndReviewerWriteMetrics(t *testing.T) {
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }() // cmdReviewer hides the memory
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, text string) string {
		if err := os.WriteFile(file(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file(name)
	}
	// One certificate for everybody.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	crt := write("crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	pkey := write("key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})))
	srv, err := broker.Start(write("nats.conf", fmt.Sprintf("listen: \"127.0.0.1:-1\"\njetstream { store_dir: %q }\ntls { cert_file: %q, key_file: %q, ca_file: %q, verify: true }\n", file("js"), crt, pkey, crt)))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	for role, cmd := range map[string]func(context.Context, []string) error{"steward": cmdSteward, "reviewer": cmdReviewer} {
		cfg := write(role+".yaml", fmt.Sprintf("authority: {mode: observe}\nhost: mgmt1\nmetrics_file: %s\nnats: {url: %q, cert_file: %s, key_file: %s, ca_file: %s, control: {keys_file: %s, seen_file: %s}}\n",
			file(role+".prom"), srv.ClientURL(), crt, pkey, crt, file("none"), file("control.json")))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cmd(ctx, []string{"-c", cfg}) }()
		var text []byte
		for end := time.Now().Add(10 * time.Second); len(text) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			text, _ = os.ReadFile(file(role + ".prom"))
		}
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		for _, l := range []string{"rhizod_" + role + "_nats_connected 1", fmt.Sprintf("rhizod_control_usable{role=%q} 0", role), fmt.Sprintf("rhizod_setup_usable{role=%q,part=\"signing_key\"} 0", role)} {
			if !strings.Contains(string(text), l+"\n") {
				t.Errorf("%s: no %s in\n%s", role, l, text)
			}
		}
	}
}
