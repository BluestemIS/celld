package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
)

type testKeyring map[string]map[string]ed25519.PublicKey

func (k testKeyring) Key(host, role string) (ed25519.PublicKey, bool) {
	roles, ok := k[host]
	if !ok {
		return nil, false
	}
	return roles[role], true
}

func TestMaintenanceSetWiring(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := testKeyring{"mgmt1": {envelope.Steward: pub}}
	ms := NewMaintenanceSet(keys)
	now := time.Now().UTC().Truncate(time.Second)

	signer := envelope.NewSigner("mgmt1", envelope.Steward, priv)
	exc, err := signer.SignMaintenanceException("exc-live-1", "db1", "database.service", []string{"restart_unit"}, "upgrade", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := ms.Add(exc, now); err != nil {
		t.Fatal(err)
	}
	if !ms.IsSuppressed("db1", "database.service", "restart_unit", now.Add(time.Minute)) {
		t.Fatal("expected active exception to suppress matching action")
	}
	if ms.IsSuppressed("db1", "database.service", "security_alert", now.Add(time.Minute)) {
		t.Fatal("security_alert must never be suppressed")
	}
	if ms.IsSuppressed("db1", "nginx.service", "restart_unit", now.Add(time.Minute)) {
		t.Fatal("unrelated unit must not be suppressed")
	}
	ms.Revoke("exc-live-1")
	if ms.IsSuppressed("db1", "database.service", "restart_unit", now.Add(time.Minute)) {
		t.Fatal("revoked exception must stop suppressing immediately")
	}

	// Verify SaveFile / LoadFile round-trip and automatic expiry drop.
	exc2, err := signer.SignMaintenanceException("exc-live-2", "web1", "nginx.service", []string{"restart_unit"}, "reload", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := ms.Add(exc2, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "maint.json")
	if err := ms.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	ms2 := NewMaintenanceSet(keys)
	if err := ms2.LoadFile(path, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !ms2.IsSuppressed("web1", "nginx.service", "restart_unit", now.Add(time.Minute)) {
		t.Fatal("expected loaded exception to suppress matching action")
	}
	if ms2.IsSuppressed("web1", "nginx.service", "restart_unit", now.Add(6*time.Minute)) {
		t.Fatal("expired exception must stop suppressing")
	}
}
