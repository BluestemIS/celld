package node_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// The data of the broker is put back to a time before the pause, as after a restore from backup.
func TestRestoredBrokerDoesNotRelease(t *testing.T) {
	dir := t.TempDir()
	p := generateTestPKI(t, dir, []string{"node1.mesh.example", "mgmt1.mesh.example"})
	conf := writeNATSConf(t, dir, p)
	sw := controltest.New(t)
	host := sw.Host()
	open := func(cfg control.Config) (*broker.Server, *nervous.Client) {
		t.Helper()
		s, err := broker.Start(conf)
		if err != nil {
			t.Fatal(err)
		}
		c, err := nervous.Connect(nervous.Config{Gate: authority.New("execd", authority.Enforce), URL: s.ClientURL(), CertFile: p.certs["mgmt1.mesh.example"][0],
			KeyFile: p.certs["mgmt1.mesh.example"][1], CAFile: p.caFile, Name: "mgmt1", Control: cfg})
		if err != nil {
			t.Fatal(err)
		}
		return s, c
	}
	want := func(c *nervous.Client, paused bool, reason string) {
		t.Helper()
		got, why, err := c.IsPaused(context.Background(), "node1")
		if got != paused || !strings.Contains(why, reason) {
			t.Fatalf("paused=%v %q %v, want %v %q", got, why, err, paused, reason)
		}
		if err := c.MayAct(context.Background(), "restart_unit", "x", "node1"); (err != nil) != paused {
			t.Fatal("MayAct", err)
		}
	}
	js, backup := filepath.Join(dir, "js"), filepath.Join(dir, "backup")

	s, c := open(host)
	want(c, true, "missing")
	sw.Start(t, c)
	want(c, false, "")
	c.Close()
	s.Shutdown()
	if err := os.CopyFS(backup, os.DirFS(js)); err != nil {
		t.Fatal(err)
	}

	s, c = open(host)
	want(c, false, "")
	if err := sw.Pause(c, control.All); err != nil {
		t.Fatal(err)
	}
	want(c, true, "test pause")
	c.Close()
	s.Shutdown()
	if err := os.Rename(js, js+".new"); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(js, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}

	s, c = open(host)
	defer s.Shutdown()
	defer c.Close()
	want(c, true, "older")
	if err := sw.Init(c); err != nil {
		t.Fatal(err)
	}
	want(c, true, "not released yet")
	if err := sw.Release(c, control.All); err != nil {
		t.Fatal(err)
	}
	want(c, false, "")

	// A record is deleted.
	jsc, _ := c.Conn().JetStream()
	kv, err := jsc.KeyValue(protocol.BucketState)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{control.KeyStop, control.KeyRelease} {
		if err := kv.Delete(k); err != nil {
			t.Fatal(err)
		}
		want(c, true, "missing")
		if err := sw.Init(c); err != nil {
			t.Fatal(err)
		}
		if err := sw.Release(c, control.All); err != nil {
			t.Fatal(err)
		}
		want(c, false, "")
	}
}

// Restoring real JetStream broker storage from before lease turnover cannot let the old lease act or reuse epochs.
func TestRestoredBrokerDoesNotRestoreOldLease(t *testing.T) {
	dir := t.TempDir()
	p := generateTestPKI(t, dir, []string{"node1.mesh.example", "mgmt1.mesh.example"})
	conf := writeNATSConf(t, dir, p)
	sw := controltest.New(t)
	host := sw.Host()
	fenceDir := filepath.Join(dir, "fence")
	const shortTTL = 120 * time.Millisecond

	open := func() (*broker.Server, *nervous.Client) {
		t.Helper()
		s, err := broker.Start(conf)
		if err != nil {
			t.Fatal(err)
		}
		c, err := nervous.Connect(nervous.Config{
			Gate:     authority.New("execd", authority.Enforce),
			URL:      s.ClientURL(),
			CertFile: p.certs["node1.mesh.example"][0],
			KeyFile:  p.certs["node1.mesh.example"][1],
			CAFile:   p.caFile,
			Name:     "node1",
			Control:  host,
		})
		if err != nil {
			s.Shutdown()
			t.Fatal(err)
		}
		return s, c
	}

	js, backup := filepath.Join(dir, "js"), filepath.Join(dir, "backup-lease")

	// 1. Initialize control, acquire epoch 1, and snapshot the JetStream store while epoch 1 is active.
	s1, c1 := open()
	sw.Start(t, c1)
	m1 := lease.NewManager(c1, lease.Config{Owner: "node1", Dir: fenceDir, TTL: shortTTL})
	oldLease, err := m1.Host("node1", "hv2").Acquire(context.Background(), "epoch-1")
	if err != nil {
		t.Fatal(err)
	}
	defer oldLease.Release()
	if oldLease.Epoch() != 1 {
		t.Fatalf("expected epoch 1, got %d", oldLease.Epoch())
	}
	c1.Close()
	s1.Shutdown()
	if err := os.CopyFS(backup, os.DirFS(js)); err != nil {
		t.Fatal(err)
	}

	// 2. Restart broker, let epoch 1 lapse, acquire epoch 2 on the host, and advance pause generation.
	s2, c2 := open()
	m2 := lease.NewManager(c2, lease.Config{Owner: "node1", Dir: fenceDir, TTL: shortTTL})
	// First sight starts the monotonic TTL timer; wait past shortTTL for takeover.
	_, _ = m2.Host("node1", "hv2").Acquire(context.Background(), "probe")
	time.Sleep(shortTTL + 40*time.Millisecond)
	lease2, err := m2.Host("node1", "hv2").Acquire(context.Background(), "epoch-2")
	if err != nil {
		t.Fatal(err)
	}
	if lease2.Epoch() != 2 {
		t.Fatalf("expected epoch 2, got %d", lease2.Epoch())
	}
	if err := sw.Pause(c2, control.All); err != nil {
		t.Fatal(err)
	}
	if paused, _, _ := c2.IsPaused(context.Background(), "node1"); !paused {
		t.Fatal("expected host to observe pause before broker restore")
	}
	lease2.Release()
	c2.Close()
	s2.Shutdown()

	// 3. Restore pre-turnover JetStream data (where epoch 1 was active and unpaused).
	if err := os.Rename(js, js+".after"); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(js, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}

	s3, c3 := open()
	defer s3.Shutdown()
	defer c3.Close()

	// Host control state rejects the older restored generation even though the broker looks healthy.
	if err := c3.MayAct(context.Background(), "restart_unit", "db.service", "node1"); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("expected MayAct to refuse restored control state, got %v", err)
	}
	// Stale epoch-1 handle cannot act against the host fence (which already recorded epoch 2).
	ran := false
	if err := oldLease.Act(context.Background(), "restart", "db.service", nil, func(context.Context) error { ran = true; return nil }); ran || err == nil {
		t.Fatalf("stale epoch-1 lease acted after broker restore: ran=%v err=%v", ran, err)
	}

	// Even after operator re-initializes and releases control, the next lease allocates epoch 3 (never reusing 1 or 2).
	if err := sw.Init(c3); err != nil {
		t.Fatal(err)
	}
	if err := sw.Release(c3, control.All); err != nil {
		t.Fatal(err)
	}
	m3 := lease.NewManager(c3, lease.Config{Owner: "node1", Dir: fenceDir, TTL: shortTTL})
	_, _ = m3.Host("node1", "hv2").Acquire(context.Background(), "probe-restored")
	time.Sleep(shortTTL + 40*time.Millisecond)
	lease3, err := m3.Host("node1", "hv2").Acquire(context.Background(), "epoch-3")
	if err != nil {
		t.Fatal(err)
	}
	defer lease3.Release()
	if lease3.Epoch() != 3 {
		t.Fatalf("expected monotonic epoch 3 after broker restore, got %d", lease3.Epoch())
	}
}
