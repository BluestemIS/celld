package envelope

import (
	"errors"
	"testing"
	"time"
)

func TestSignedMaintenanceException(t *testing.T) {
	f := setup(t)
	now := f.now
	keys := f.keys
	steward := NewSigner("mgmt1", Steward, f.priv["mgmt1"])
	steward.now = f.clock
	warden := NewSigner("hv1", Warden, f.priv["hv1"])
	warden.now = f.clock
	node := NewSigner("node1", Node, f.priv["node1"])
	node.now = f.clock

	// Nodes and Wardens may not sign maintenance exceptions.
	if _, err := node.SignMaintenanceException("exc-0", "db1", "database.service", []string{"restart_unit"}, "upgrade", 15*time.Minute); err == nil {
		t.Fatal("expected node signer to be refused")
	}
	if _, err := warden.SignMaintenanceException("exc-w", "db1", "database.service", []string{"restart_unit"}, "upgrade", 15*time.Minute); err == nil {
		t.Fatal("expected warden signer to be refused")
	}

	// TTL bounds enforced.
	if _, err := steward.SignMaintenanceException("exc-ttl", "db1", "database.service", []string{"restart_unit"}, "too long", MaxMaintenanceExceptionTTL+time.Second); err == nil {
		t.Fatal("expected over-long TTL to be refused")
	}

	exc, err := steward.SignMaintenanceException("exc-1", "db1", "database.service", []string{"restart_unit"}, "planned upgrade", 30*time.Minute)
	if err != nil {
		t.Fatalf("SignMaintenanceException: %v", err)
	}

	// Exact match is suppressed.
	ok, err := exc.Suppresses(keys, nil, "db1", "database.service", "restart_unit", now.Add(5*time.Minute))
	if err != nil || !ok {
		t.Fatalf("expected matching action suppressed, got ok=%v err=%v", ok, err)
	}

	// Security visibility / threat alerts are NEVER suppressed even inside a valid exception.
	for _, secAction := range []string{"security_alert", "threat_alert", "audit_log"} {
		ok, err := exc.Suppresses(keys, nil, "db1", "database.service", secAction, now.Add(5*time.Minute))
		if err != nil || ok {
			t.Fatalf("security action %q must never be suppressed, got ok=%v err=%v", secAction, ok, err)
		}
	}

	// Non-matching host, unit, or action is NOT suppressed.
	for _, tc := range []struct {
		name, host, unit, action string
	}{
		{"wrong host", "app1", "database.service", "restart_unit"},
		{"wrong unit", "db1", "nginx.service", "restart_unit"},
		{"wrong action", "db1", "database.service", "reboot_host"},
	} {
		ok, err := exc.Suppresses(keys, nil, tc.host, tc.unit, tc.action, now.Add(5*time.Minute))
		if err != nil || ok {
			t.Fatalf("%s: expected not suppressed, got ok=%v err=%v", tc.name, ok, err)
		}
	}

	// Expiry stops suppression so affected units are re-probed.
	if _, err := exc.Suppresses(keys, nil, "db1", "database.service", "restart_unit", now.Add(30*time.Minute)); err == nil {
		t.Fatal("expected expired exception to be refused")
	}

	// Revocation stops suppression immediately.
	revoked := map[string]bool{"exc-1": true}
	var ref *Refused
	if _, err := exc.Suppresses(keys, revoked, "db1", "database.service", "restart_unit", now.Add(5*time.Minute)); !errors.As(err, &ref) || ref.Reason != "revoked" {
		t.Fatalf("expected revoked refusal, got %v", err)
	}

	// Tampered scope fails signature verification.
	tampered := exc
	tampered.Unit = "nginx.service"
	if _, err := tampered.Suppresses(keys, nil, "db1", "nginx.service", "restart_unit", now.Add(5*time.Minute)); !errors.As(err, &ref) || ref.Reason != "signature" {
		t.Fatalf("expected signature refusal on tampered scope, got %v", err)
	}

	// Future exception beyond clock skew is refused.
	if _, err := exc.Suppresses(keys, nil, "db1", "database.service", "restart_unit", now.Add(-Skew-time.Second)); !errors.As(err, &ref) || ref.Reason != "future" {
		t.Fatalf("expected future refusal, got %v", err)
	}
}
