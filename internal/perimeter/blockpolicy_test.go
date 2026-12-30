package perimeter

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPerimeterBlockPolicy(t *testing.T) {
	pol, err := DefaultBlockPolicy("203.0.113.10/32") // shared proxy
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenBlockLedger(filepath.Join(t.TempDir(), "pf_blocks.json"), pol)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	ledger.now = func() time.Time { return now }

	if err := ledger.SeedOperatorEntry("198.51.100.7/32", "operator"); err != nil {
		t.Fatal(err)
	}

	// Protected addresses, shared proxies, broad prefixes, and operator-owned entries must be rejected.
	bad := []struct {
		name string
		req  BlockRequest
	}{
		{"lan", BlockRequest{RequestID: "r1", Target: "10.20.30.40", Owner: "rhizod", TTL: time.Hour}},
		{"loopback", BlockRequest{RequestID: "r2", Target: "127.0.0.1", Owner: "rhizod", TTL: time.Hour}},
		{"shared proxy", BlockRequest{RequestID: "r3", Target: "203.0.113.10", Owner: "rhizod", TTL: time.Hour}},
		{"broad prefix /24", BlockRequest{RequestID: "r4", Target: "198.51.100.0/24", Owner: "rhizod", TTL: time.Hour}},
		{"broad ipv6", BlockRequest{RequestID: "r5", Target: "2001:db8::/64", Owner: "rhizod", TTL: time.Hour}},
		{"operator-owned", BlockRequest{RequestID: "r6", Target: "198.51.100.7", Owner: "rhizod", TTL: time.Hour}},
		{"overlong ttl", BlockRequest{RequestID: "r7", Target: "198.51.100.9", Owner: "rhizod", TTL: MaxBlockTTL + time.Second}},
	}
	for _, tc := range bad {
		if err := ledger.Apply(tc.req, true); err == nil {
			t.Errorf("%s: expected rejection, got nil", tc.name)
		}
	}

	// Valid single-host block succeeds; replay is rejected.
	good := BlockRequest{RequestID: "ok-1", Target: "198.51.100.42", Owner: "rhizod", TTL: 15 * time.Minute}
	if err := ledger.Apply(good, true); err != nil {
		t.Fatalf("expected valid block to succeed: %v", err)
	}
	if err := ledger.Apply(good, true); err == nil {
		t.Fatal("expected replayed request_id to be rejected")
	}

	// Expiry removes only rhizod's expired entry; operator entry remains intact.
	now = now.Add(15 * time.Minute)
	expired, err := ledger.Reconcile("rhizod")
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 1 || expired[0] != "198.51.100.42/32" {
		t.Fatalf("expected [198.51.100.42/32] expired, got %v", expired)
	}
	if _, ok := ledger.entries["198.51.100.7/32"]; !ok {
		t.Fatal("operator-owned entry was removed during rhizod reconcile")
	}
}

func TestPerimeterRestartReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pf_blocks.json")
	pol, err := DefaultBlockPolicy()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	l1, err := OpenBlockLedger(path, pol)
	if err != nil {
		t.Fatal(err)
	}
	l1.now = func() time.Time { return now }
	if err := l1.SeedOperatorEntry("198.51.100.7", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := l1.Apply(BlockRequest{RequestID: "short", Target: "198.51.100.11", Owner: "rhizod", TTL: 5 * time.Minute}, true); err != nil {
		t.Fatal(err)
	}
	if err := l1.Apply(BlockRequest{RequestID: "long", Target: "198.51.100.12", Owner: "rhizod", TTL: 60 * time.Minute}, true); err != nil {
		t.Fatal(err)
	}

	// Simulate firewall restart + broker loss: reopen ledger from disk 10 minutes later.
	now = now.Add(10 * time.Minute)
	l2, err := OpenBlockLedger(path, pol)
	if err != nil {
		t.Fatal(err)
	}
	l2.now = func() time.Time { return now }

	// No new autonomous blocks admitted while broker is disconnected.
	if err := l2.Apply(BlockRequest{RequestID: "offline", Target: "198.51.100.99", Owner: "rhizod", TTL: 10 * time.Minute}, false); err == nil {
		t.Fatal("expected block request to be refused while broker is disconnected")
	}

	// Reconcile expires only the short entry, keeps long and operator entries.
	expired, err := l2.Reconcile("rhizod")
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 1 || expired[0] != "198.51.100.11/32" {
		t.Fatalf("expected [198.51.100.11/32] expired, got %v", expired)
	}
	if _, ok := l2.entries["198.51.100.12/32"]; !ok {
		t.Fatal("expected active entry 198.51.100.12/32 to survive restart")
	}
	if _, ok := l2.entries["198.51.100.7/32"]; !ok {
		t.Fatal("expected operator entry 198.51.100.7/32 to survive restart")
	}
}

func TestSensorBlockLedgerWiring(t *testing.T) {
	// Unconfigured sensor fails closed on ApplyBlock.
	ro := New(Config{Host: "firewall"}, nil, &pfProbe{})
	if err := ro.ApplyBlock(BlockRequest{RequestID: "r1", Target: "203.0.113.5", Owner: "firewall", TTL: time.Minute}, true); err == nil {
		t.Fatal("expected read-only sensor without block_ledger_file to refuse ApplyBlock")
	}

	path := filepath.Join(t.TempDir(), "ledger.json")
	s := New(Config{Host: "firewall", BlockLedgerFile: path}, nil, &pfProbe{})
	if err := s.ApplyBlock(BlockRequest{RequestID: "r2", Target: "203.0.113.6", Owner: "firewall", TTL: time.Minute}, false); err == nil {
		t.Fatal("expected disconnected broker to refuse ApplyBlock")
	}
	if err := s.ApplyBlock(BlockRequest{RequestID: "r3", Target: "203.0.113.7", Owner: "firewall", TTL: time.Minute}, true); err != nil {
		t.Fatalf("ApplyBlock failed: %v", err)
	}
	s.ledger.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	s.PollOnce(t.Context())
	if _, ok := s.ledger.entries["203.0.113.7/32"]; ok {
		t.Fatal("expected PollOnce to reconcile expired entry")
	}
}
