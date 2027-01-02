//go:build linux

package discover

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

func hexIPv4(ip string) string {
	a := netip.MustParseAddr(ip).As4()
	w := binary.NativeEndian.Uint32(a[:])
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], w)
	return strings.ToUpper(hex.EncodeToString(be[:]))
}

func hexIPv6(ip string) string {
	a := netip.MustParseAddr(ip).As16()
	var out [16]byte
	for i := 0; i < 16; i += 4 {
		w := binary.NativeEndian.Uint32(a[i : i+4])
		binary.BigEndian.PutUint32(out[i:i+4], w)
	}
	return strings.ToUpper(hex.EncodeToString(out[:]))
}

func TestProcScannerParsesSocketsAndCgroups(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Build /proc/net/tcp:
	// - LISTEN 0.0.0.0:8080 (inode 1001, app.service)
	// - LISTEN 127.0.0.1:9100 (inode 1002, node_exporter.service)
	// - ESTABLISHED inbound 192.168.1.10:8080 <- 192.168.1.99:55123 (must be ignored as inbound)
	// - ESTABLISHED outbound 192.168.1.10:49152 -> 192.168.1.20:5432 (inode 2001, app.service)
	// - ESTABLISHED loopback 127.0.0.1:49200 -> 127.0.0.1:9100 (ignored as loopback)
	tcpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		fmt.Sprintf("   0: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 1001 1 0", hexIPv4("0.0.0.0")),
		fmt.Sprintf("   1: %s:238C 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 1002 1 0", hexIPv4("127.0.0.1")),
		fmt.Sprintf("   2: %s:1F90 %s:D753 01 00000000:00000000 00:00000000 00000000   100        0 1003 1 0", hexIPv4("192.168.1.10"), hexIPv4("192.168.1.99")),
		fmt.Sprintf("   3: %s:C000 %s:1538 01 00000000:00000000 00:00000000 00000000   100        0 2001 1 0", hexIPv4("192.168.1.10"), hexIPv4("192.168.1.20")),
		fmt.Sprintf("   4: %s:C030 %s:238C 01 00000000:00000000 00:00000000 00000000   100        0 2002 1 0", hexIPv4("127.0.0.1"), hexIPv4("127.0.0.1")),
		fmt.Sprintf("   5: %s:C031 %s:1F96 01 00000000:00000000 00:00000000 00000000   100        0 2004 1 0", hexIPv4("192.168.1.10"), hexIPv4("192.168.1.10")),
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build /proc/net/tcp6 with an IPv4-mapped IPv6 outbound connection to 192.168.1.30:6379 (0x18EB).
	tcp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		fmt.Sprintf("   0: %s:C001 %s:18EB 01 00000000:00000000 00:00000000 00000000   100        0 2003 1 0",
			hexIPv6("::ffff:192.168.1.10"), hexIPv6("::ffff:192.168.1.30")),
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte(tcp6Content), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fake PID 100 -> app.service owning inodes 1001 & 2001.
	mkProc := func(pid, comm, cgroup string, inodes []string) {
		t.Helper()
		pdir := filepath.Join(root, pid)
		if err := os.MkdirAll(filepath.Join(pdir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(pdir, "comm"), []byte(comm+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(pdir, "cgroup"), []byte(cgroup+"\n"), 0o644)
		for i, ino := range inodes {
			_ = os.Symlink("socket:["+ino+"]", filepath.Join(pdir, "fd", fmt.Sprintf("%d", i+3)))
		}
	}
	mkProc("100", "myapp", "0::/system.slice/app.service", []string{"1001", "2001"})
	mkProc("200", "node_exporter", "1:name=systemd:/system.slice/node_exporter.service", []string{"1002"})
	mkProc("300", "bash", "0::/user.slice/user-1000.slice/session-1.scope", nil) // must be ignored

	scanner := &ProcScanner{
		ProcRoot: root,
		AddrsFn:  func() ([]string, error) { return []string{"192.168.1.10"}, nil },
	}
	raw, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(raw.Units) != 2 || raw.Units[0] != "app.service" || raw.Units[1] != "node_exporter.service" {
		t.Fatalf("unexpected units: %v", raw.Units)
	}
	if len(raw.Listeners) != 2 {
		t.Fatalf("expected 2 listeners, got %+v", raw.Listeners)
	}
	if len(raw.Outbound) != 2 {
		t.Fatalf("expected 2 outbound edges (192.168.1.20:5432 and unmapped 192.168.1.30:6379), got %+v", raw.Outbound)
	}
	foundPG, foundRedis := false, false
	for _, ob := range raw.Outbound {
		if ob.RemoteIP == "192.168.1.20" && ob.RemotePort == 5432 && ob.LocalUnit == "app.service" && ob.LocalProcess == "myapp" {
			foundPG = true
		}
		if ob.RemoteIP == "192.168.1.30" && ob.RemotePort == 6379 && ob.LocalUnit == "" {
			foundRedis = true
		}
	}
	if !foundPG || !foundRedis {
		t.Fatalf("outbound mismatch: %+v", raw.Outbound)
	}
}

type fakeScanner struct {
	raw RawScan
}

func (f *fakeScanner) Scan(context.Context) (RawScan, error) { return f.raw, nil }

func TestKeeperPeerResolutionStabilityPersistenceAndSuggestions(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "discovery.json")
	sc := &fakeScanner{raw: RawScan{
		Addresses: []string{"192.168.1.10"},
		Units:     []string{"app.service", "caddy.service", "systemd-journald.service"},
		Listeners: []RawListener{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 8080, Unit: "app.service", Process: "myapp"},
			{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Unit: "caddy.service", Process: "caddy"},
			{Proto: "tcp", Addr: "127.0.0.1", Port: 9100, Loopback: true, Unit: "app.service", Process: "myapp"},
		},
		Outbound: []RawOutbound{
			{LocalUnit: "app.service", LocalProcess: "myapp", RemoteIP: "192.168.1.20", RemotePort: 5432},
			{LocalUnit: "app.service", LocalProcess: "myapp", RemoteIP: "192.168.1.99", RemotePort: 9000},
		},
	}}

	cfg := Config{
		Enabled:                  true,
		IntervalSec:              60,
		StateFile:                stateFile,
		PromoteAfterObservations: 2,
		EdgeTTLHours:             24,
		ExcludeUnits:             []string{"systemd-*.service"},
	}
	managed := map[string]bool{"app.service": true}
	provides := map[string][]string{"app.service": {"web-api"}}

	k := New(cfg, "app1", managed, provides, sc)
	if k == nil {
		t.Fatal("expected non-nil keeper")
	}

	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	peers := []protocol.Heartbeat{
		{
			Host:      "db1",
			Timestamp: t0,
			Healthy:   true,
			Discovery: &protocol.Discovery{
				Addresses: []string{"192.168.1.20"},
				Listeners: []protocol.Listener{
					{Unit: "postgresql.service", Proto: "tcp", Port: 5432, Provides: []string{"postgres"}},
				},
			},
		},
	}

	// Scan 1: provisional (obs=1 < 2).
	st1, err := k.Scan(context.Background(), peers, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(st1.Services) != 2 {
		t.Fatalf("expected 2 services (systemd-journald excluded), got %+v", st1.Services)
	}
	if up := k.InferredUpstreams(); len(up) != 0 {
		t.Fatalf("expected no stable upstreams after 1 observation, got %v", up)
	}

	// Reload from disk into a fresh Keeper to verify durable persistence.
	k2 := New(cfg, "app1", managed, provides, sc)
	st2, err := k2.Scan(context.Background(), peers, t0.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(st2.Edges) != 2 {
		t.Fatalf("expected 2 edges, got %+v", st2.Edges)
	}

	up := k2.InferredUpstreams()
	if len(up) != 1 || up[0] != "postgres" {
		t.Fatalf("expected stable inferred upstream [postgres], got %v", up)
	}

	// Heartbeat summary must exclude loopback listeners and include non-loopback ports + inferred deps.
	hb := k2.Discovery()
	if hb == nil {
		t.Fatal("expected non-nil discovery heartbeat")
	}
	if len(hb.Listeners) != 2 {
		t.Fatalf("expected 2 non-loopback listeners in heartbeat, got %+v", hb.Listeners)
	}
	if len(hb.InferredDeps) != 1 || hb.InferredDeps[0] != "postgres" {
		t.Fatalf("unexpected hb inferred deps: %v", hb.InferredDeps)
	}

	// Suggestions should propose unmanaged caddy.service (observe: true) and postgres dependency.
	unitYAML := k2.SuggestUnitsYAML()
	if !strings.Contains(unitYAML, "caddy.service") || !strings.Contains(unitYAML, "observe: true") || strings.Contains(unitYAML, "app.service") {
		t.Fatalf("unexpected unit suggestions:\n%s", unitYAML)
	}
	depYAML := k2.SuggestDependenciesYAML(nil)
	if !strings.Contains(depYAML, "upstream: postgres") || !strings.Contains(depYAML, "owner: db1") {
		t.Fatalf("unexpected dependency suggestions:\n%s", depYAML)
	}
	// If already statically declared, it should not be re-suggested.
	if s := k2.SuggestDependenciesYAML([]string{"postgres"}); s != "" {
		t.Fatalf("expected empty suggestion when already known, got:\n%s", s)
	}

	// Prometheus metrics check.
	m := k2.Metrics("serve")
	if !strings.Contains(m, `rhizod_discovered_services{role="serve",managed="true"} 1`) ||
		!strings.Contains(m, `rhizod_discovered_services{role="serve",managed="false"} 1`) ||
		!strings.Contains(m, `rhizod_discovered_edges{role="serve",stable="true",resolved="true"} 1`) {
		t.Fatalf("unexpected metrics:\n%s", m)
	}

	// TTL pruning: advance past EdgeTTLHours with empty scan -> old edges/services drop.
	sc.raw = RawScan{Addresses: []string{"192.168.1.10"}}
	st3, err := k2.Scan(context.Background(), peers, t0.Add(26*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(st3.Services) != 0 || len(st3.Edges) != 0 {
		t.Fatalf("expected TTL pruning to clear stale entries, got services=%d edges=%d", len(st3.Services), len(st3.Edges))
	}
}

func TestKeeperCapsAndReadOnlyMode(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "discovery.json")
	var units []string
	var outbound []RawOutbound
	for i := 0; i < 10; i++ {
		units = append(units, fmt.Sprintf("svc-%d.service", i))
		outbound = append(outbound, RawOutbound{
			LocalUnit:  "svc-0.service",
			RemoteIP:   fmt.Sprintf("10.0.0.%d", i+1),
			RemotePort: 8080,
		})
	}
	sc := &fakeScanner{raw: RawScan{
		Addresses: []string{"10.0.0.100"},
		Units:     units,
		Outbound:  outbound,
	}}
	cfg := Config{
		Enabled:                  true,
		StateFile:                stateFile,
		MaxServices:              3,
		MaxEdges:                 4,
		PromoteAfterObservations: 1,
	}
	k := New(cfg, "app1", map[string]bool{"svc-9.service": true}, nil, sc)
	k.SetReadOnly(true)
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// Stale peer must not resolve.
	stalePeer := protocol.Heartbeat{
		Host:      "old-peer",
		Timestamp: t0.Add(-10 * time.Minute),
		Discovery: &protocol.Discovery{Addresses: []string{"10.0.0.1"}},
	}
	freshPeer := protocol.Heartbeat{
		Host:      "fresh-peer",
		Timestamp: t0,
		Discovery: &protocol.Discovery{Addresses: []string{"10.0.0.5"}},
	}
	st, err := k.Scan(context.Background(), []protocol.Heartbeat{stalePeer, freshPeer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Services) != 3 {
		t.Fatalf("expected MaxServices cap of 3, got %d", len(st.Services))
	}
	if len(st.Edges) != 4 {
		t.Fatalf("expected MaxEdges cap of 4, got %d", len(st.Edges))
	}
	// Managed unit must survive cap pruning.
	foundManaged := false
	for _, s := range st.Services {
		if s.Unit == "svc-9.service" && s.Managed {
			foundManaged = true
		}
	}
	if !foundManaged {
		t.Fatalf("expected managed svc-9.service to survive cap pruning: %+v", st.Services)
	}
	// Fresh peer edge must survive cap pruning and stale peer must not resolve.
	foundFresh := false
	for _, e := range st.Edges {
		if e.PeerHost == "old-peer" {
			t.Fatalf("stale peer heartbeat should not have resolved: %+v", e)
		}
		if e.PeerHost == "fresh-peer" && e.RemoteIP == "10.0.0.5" {
			foundFresh = true
		}
	}
	if !foundFresh {
		t.Fatalf("expected resolved fresh-peer edge to survive cap pruning: %+v", st.Edges)
	}
	// ReadOnly mode must not have written stateFile.
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected read-only scan not to create %s", stateFile)
	}
}
