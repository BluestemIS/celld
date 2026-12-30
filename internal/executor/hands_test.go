package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestHands(t *testing.T) {
	ctx := context.Background()
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	hands := Hands{Host: "node1", Caller: h.client}
	id := protocol.NewIncidentID()
	reason := func(err error) string {
		var no *Denied
		if errors.As(err, &no) {
			return no.Reason
		}
		return ""
	}
	if err := hands.Restart(ctx, "demo-db.service", id, false); err != nil {
		t.Fatal(err)
	}
	if err := hands.Restart(ctx, "demo-db.service", id, false); reason(err) != DeniedBudget {
		t.Fatalf("second restart: %v", err)
	}
	// Restarts after a repair go beyond the limit of the unit, but only a few.
	for i := 0; i < maxAfterRepair; i++ {
		if err := hands.Restart(ctx, "demo-db.service", id, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := hands.Restart(ctx, "demo-db.service", id, true); reason(err) != DeniedBudget {
		t.Fatalf("one more after a repair: %v", err)
	}
	if err := hands.Restart(ctx, "other.service", id, false); reason(err) != "allowlist" {
		t.Fatal(err)
	}
	if err := (Hands{Host: "node3", Caller: h.client}).Restart(ctx, "demo-db.service", id, true); reason(err) != "resource" {
		t.Fatal(err)
	}
	// The file and its restart are one change. The restart is counted, but not refused.
	content := []byte("A=1\n")
	if err := hands.ApplyFile(ctx, h.target, content, nil); reason(err) != "approval_unsigned" {
		t.Fatal(err)
	}
	if err := hands.ApplyFile(ctx, h.target, content, h.approve(t, content)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(h.target); string(got) != "A=1\n" {
		t.Fatal(string(got))
	}
	if err := (Hands{Host: "node1"}).Restart(ctx, "demo-db.service", id, false); !errors.Is(err, ErrNoAnswer) {
		t.Fatal(err)
	}
	if err := (Hands{Host: "node1", Caller: NewClient(h.sock + "x")}).Restart(ctx, "demo-db.service", id, false); !errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "no such file") {
		t.Fatal(err)
	}
}

// A crash during the change of a file without a unit must not block the host for good.
func TestFileWithoutUnitSettles(t *testing.T) {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	if _, err := h.srv.Settled(context.Background(), lease.Work{Target: "/etc/demo/app.conf"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.Settled(context.Background(), lease.Work{Target: "something"}); err == nil {
		t.Fatal("unknown target settled")
	}
}
