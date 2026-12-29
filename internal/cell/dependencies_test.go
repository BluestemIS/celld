package cell

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLoadDependencyInventoryAndUpstreams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deps.yaml")
	content := `version: 1
dependencies:
  - upstream: "hv-a:incus"
    owner: hv-a
    kind: hypervisor
    dependents: [app-1, db-1]
  - upstream: "db-1:9000"
    owner: db-1
    kind: database
    dependents: [app-1]
  - upstream: "gw-1:dns_dhcp"
    owner: gw-1
    kind: perimeter
    dependents: [hv-a, gw-1]
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := LoadDependencyInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	got := inv.UpstreamsFor("app-1")
	want := []string{"db-1:9000", "hv-a:incus"}
	if !slices.Equal(got, want) {
		t.Fatalf("UpstreamsFor(app-1) = %v, want %v", got, want)
	}
	// Self-owned upstream must never be returned.
	if gw := inv.UpstreamsFor("gw-1"); len(gw) != 0 {
		t.Fatalf("UpstreamsFor(gw-1) = %v, want empty", gw)
	}
	c := &Cell{hostDeps: got}
	merged := c.effectiveDepends(UnitConfig{Name: "nginx.service", DependsOn: []string{"custom:1", "db-1:9000"}})
	if len(merged) != 3 {
		t.Fatalf("effectiveDepends = %v, want 3 unique entries", merged)
	}
}
