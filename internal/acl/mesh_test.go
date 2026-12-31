package acl_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/acl"
	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats.go"
)

const dom = "rhizod.test"

func testConfig() acl.Config {
	return acl.Config{Domain: dom, Brokers: []string{"b0.test.lan", "b1.test.lan", "b2.test.lan"}, Identities: []acl.Identity{
		{Role: acl.Node, Host: "node1", Hypervisor: "hv1"},
		{Role: acl.Node, Host: "node3", Hypervisor: "hv2"},
		{Role: acl.Warden, Host: "hv1"}, {Role: acl.Warden, Host: "hv2"},
		{Role: acl.Steward, Host: "mgmt1"}, {Role: acl.Ambassador, Host: "ambassador"},
		{Role: acl.Perimeter, Host: "firewall"}, {Role: acl.Dashboard, Host: "rhizodash"}, {Role: acl.Operator, Host: "mgmt1"},
		{Role: acl.Reviewer, Host: "node1"}, {Role: acl.Executor, Host: "node1"}, {Role: acl.Executor, Host: "node3"},
	}}
}

// testMesh is three brokers on loopback. "observer.test.lan" is a hub user that exists only here and sees every message.
type testMesh struct {
	dir, ca, urls string
	caKey         *ecdsa.PrivateKey
	caCert        *x509.Certificate
	confs         []string
	servers       []*broker.Server
	serial        int64
	sw            *controltest.Switch
}

func (m *testMesh) cert(t *testing.T, cn string, until time.Duration) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m.serial++
	c := &x509.Certificate{SerialNumber: big.NewInt(m.serial), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(until), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	parent, signer := m.caCert, m.caKey
	if parent == nil {
		c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		parent, signer, m.caCert, m.caKey = c, key, c, key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	base := filepath.Join(m.dir, fmt.Sprintf("%s-%d", cn, m.serial))
	for f, b := range map[string]*pem.Block{base + ".crt": {Type: "CERTIFICATE", Bytes: der}, base + ".key": {Type: "EC PRIVATE KEY", Bytes: kd}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return base + ".crt", base + ".key"
}

func (m *testMesh) writeAccounts(t *testing.T, c acl.Config) {
	t.Helper()
	text, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	const anchor = "jetstream: enabled\n    users: [\n"
	if strings.Count(text, anchor) != 1 {
		t.Fatal("hub users not found")
	}
	text = strings.Replace(text, anchor, anchor+"      {user: \"observer.test.lan\"}\n", 1)
	if err := os.WriteFile(filepath.Join(m.dir, "accounts.conf"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ports(t *testing.T, n int) []int {
	var out []int
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	return out
}

func startMesh(t *testing.T) *testMesh {
	t.Helper()
	m := &testMesh{dir: t.TempDir(), sw: controltest.New(t)}
	m.ca, _ = m.cert(t, "test-ca", 24*time.Hour)
	c := testConfig()
	m.writeAccounts(t, c)
	p := ports(t, 6)
	var urls, routes []string
	for i := 0; i < 3; i++ {
		urls = append(urls, fmt.Sprintf("tls://127.0.0.1:%d", p[i]))
		routes = append(routes, fmt.Sprintf("\"nats-route://127.0.0.1:%d\"", p[i+3]))
	}
	m.urls = strings.Join(urls, ",")
	for i, cn := range c.Brokers {
		crt, key := m.cert(t, cn, time.Hour)
		tls := fmt.Sprintf("cert_file: %q, key_file: %q, ca_file: %q", crt, key, m.ca)
		conf := fmt.Sprintf("server_name: b%d\nlisten: \"127.0.0.1:%d\"\njetstream { store_dir: %q, domain: rhizod }\ntls { %s, verify_and_map: true }\n"+
			"cluster { name: mesh, listen: \"127.0.0.1:%d\", tls { %s, verify: true }, routes: [%s] }\ninclude \"accounts.conf\"\n",
			i, p[i], filepath.Join(m.dir, fmt.Sprintf("js%d", i)), tls, p[i+3], tls, strings.Join(routes, ","))
		f := filepath.Join(m.dir, fmt.Sprintf("b%d.conf", i))
		if err := os.WriteFile(f, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		m.confs = append(m.confs, f)
		s, err := broker.StartWithReplicas(f, 3)
		if err != nil {
			t.Fatal(err)
		}
		m.servers = append(m.servers, s)
	}
	t.Cleanup(func() {
		for _, s := range m.servers {
			if s != nil {
				s.Shutdown()
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for _, s := range m.servers {
		if err := s.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// violations collects what the broker refused.
type violations struct {
	sync.Mutex
	n int
}

func (v *violations) handler(_ *nats.Conn, _ *nats.Subscription, err error) {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "permissions violation") {
		v.Lock()
		v.n++
		v.Unlock()
	}
}

func (v *violations) take() int { v.Lock(); defer v.Unlock(); n := v.n; v.n = 0; return n }

func (m *testMesh) raw(t *testing.T, cn string, until time.Duration) (*nats.Conn, *violations, error) {
	crt, key := m.cert(t, cn, until)
	v := &violations{}
	nc, err := nats.Connect(m.urls, nats.ClientCert(crt, key), nats.RootCAs(m.ca), nats.ErrorHandler(v.handler),
		nats.ReconnectWait(100*time.Millisecond), nats.MaxReconnects(20), nats.Timeout(3*time.Second))
	if err == nil {
		t.Cleanup(nc.Close)
	}
	return nc, v, err
}

func (m *testMesh) client(t *testing.T, name string) *mesh.Client {
	t.Helper()
	crt, key := m.cert(t, name+"."+dom, time.Hour)
	role := map[string]string{"executor": "execd", "warden": "warden"}[strings.Split(name, ".")[0]]
	if role == "" {
		role = "serve"
	}
	c, err := mesh.Connect(mesh.Config{Gate: authority.New(role, authority.Enforce), URL: m.urls, CertFile: crt, KeyFile: key, CAFile: m.ca, Name: name, Control: m.sw.Host()})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(c.Close)
	return c
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

const (
	st = "$KV.mesh_state."
	ls = "$KV.mesh_leases."
)

// mayWrite is written by hand from the threat model, not from the code: everything each identity may put on the hub.
// Every other pair of identity and subject must be refused.
var mayWrite = map[string][]string{
	"node.node1": {"mesh.host.node1.heartbeat", "mesh.host.node1.recovered", "mesh.host.node1.warden.snapshot_req", "mesh.host.node1.warden.boot_verified",
		"mesh.symptoms.node1.x", "mesh.inhibit.node1.x", "mesh.audit.node1", "mesh.proposals.node1.submit", "mesh.proposals.node1.pull",
		st + "hb.node1", ls + "inhibit.node1.x"},
	"node.node3": {"mesh.host.node3.heartbeat", "mesh.host.node3.recovered", "mesh.host.node3.warden.snapshot_req", "mesh.host.node3.warden.boot_verified",
		"mesh.symptoms.node3.x", "mesh.inhibit.node3.x", "mesh.audit.node3", "mesh.proposals.node3.submit", "mesh.proposals.node3.pull",
		st + "hb.node3", ls + "inhibit.node3.x"},
	"warden.hv1": {"mesh.host.hv1.heartbeat", "mesh.host.hv1.warden.grant.x", "mesh.symptoms.hv1.x", "mesh.audit.hv1", st + "hb.hv1", ls + "lease.warden.hv1.x"},
	"warden.hv2": {"mesh.host.hv2.heartbeat", "mesh.host.hv2.warden.grant.x", "mesh.symptoms.hv2.x", "mesh.audit.hv2", st + "hb.hv2", ls + "lease.warden.hv2.x"},
	"steward.mgmt1": {"mesh.audit.mgmt1", "mesh.proposals.review.x", "mesh.proposals.result.x",
		"mesh.proposals.state.node1", "mesh.proposals.state.node3", "mesh.pull.node1.x", "mesh.pull.node3.x"},
	"ambassador.ambassador": {"mesh.host.ambassador.heartbeat", st + "hb.ambassador"},
	"perimeter.firewall":    {"mesh.host.firewall.heartbeat", "mesh.symptoms.firewall.x", "mesh.audit.firewall", st + "hb.firewall"},
	"dashboard.rhizodash":   {},
	// Next to the node on the same host, and neither can speak for it or for the other.
	"reviewer.node1": {"mesh.audit.node1", "mesh.proposals.node1.verdict"},
	"executor.node1": {"mesh.audit.node1", ls + "lease.host.node1"},
	"executor.node3": {"mesh.audit.node3", ls + "lease.host.node3"},
	"operator.mgmt1": {st + "control.stop", st + "control.release"},
}

func universe() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, l := range mayWrite {
		for _, s := range l {
			add(s)
		}
	}
	for _, s := range []string{"mesh.audit.rhizodash", "mesh.host.mgmt1.heartbeat", "mesh.anything", st + "hb.mgmt1", st + "new", st + "paused", st + "control.x", ls + "lease.new",
		"$JS.API.CONSUMER.CREATE.MESH_EVENTS", "$JS.API.CONSUMER.CREATE.KV_mesh_state.c.x", "$JS.API.CONSUMER.DURABLE.CREATE.MESH_EVENTS.d", "$JS.API.STREAM.PURGE.KV_mesh_state",
		"$JS.API.STREAM.DELETE.KV_mesh_state", "$JS.API.STREAM.UPDATE.KV_mesh_state", "$JS.API.STREAM.CREATE.evil", "$JS.API.STREAM.MSG.DELETE.KV_mesh_state",
		"$JS.API.STREAM.SNAPSHOT.KV_mesh_state", "$JS.API.STREAM.LEADER.STEPDOWN.KV_mesh_state", "$JS.API.META.LEADER.STEPDOWN",
		"$JS.rhizod.API.STREAM.PURGE.KV_mesh_state", "$JS.rhizod.API.CONSUMER.CREATE.MESH_EVENTS", "$SYS.REQ.SERVER.PING", "$SYS.REQ.ACCOUNT.HUB.CONNZ"} {
		add(s)
	}
	return out
}

func TestThreeBrokerMesh(t *testing.T) {
	m := startMesh(t)
	op := m.client(t, "operator.mgmt1")
	node1, node3 := m.client(t, "node.node1"), m.client(t, "node.node3")
	ctx := context.Background()
	if err := m.sw.Init(op); err != nil {
		t.Fatal(err)
	}
	obs, _, err := m.raw(t, "observer.test.lan", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ojs, _ := obs.JetStream()
	pauseSeq := func() uint64 {
		t.Helper()
		msg, err := ojs.GetLastMsg("KV_mesh_state", st+"control.release")
		if err != nil {
			t.Fatal("pause record gone: ", err)
		}
		return msg.Sequence
	}
	seq := pauseSeq()

	t.Run("matrix", func(t *testing.T) {
		var mu sync.Mutex
		got := map[string]bool{}
		sub, err := obs.Subscribe(">", func(msg *nats.Msg) {
			if s, ok := strings.CutPrefix(string(msg.Data), "matrix "); ok {
				mu.Lock()
				got[s] = true
				mu.Unlock()
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()
		obs.Flush()
		var want []string
		subjects := universe()
		for id, allowed := range mayWrite {
			ok := map[string]bool{}
			for _, s := range allowed {
				ok[s] = true
				want = append(want, id+" "+s)
			}
			nc, v, err := m.raw(t, id+"."+dom, time.Hour)
			if err != nil {
				t.Fatal(id, err)
			}
			refused := 0
			for _, s := range subjects {
				if !ok[s] {
					refused++
				}
				if err := nc.Publish(s, []byte("matrix "+id+" "+s)); err != nil {
					t.Fatal(err)
				}
			}
			nc.Flush()
			seen := 0
			eventually(t, fmt.Sprintf("%s: %d refusals reported", id, refused), func() bool { seen += v.take(); return seen == refused })
		}
		eventually(t, "allowed messages arrive", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= len(want) })
		time.Sleep(500 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		for _, w := range want {
			if !got[w] {
				t.Errorf("not delivered: %s", w)
			}
			delete(got, w)
		}
		for g := range got {
			t.Errorf("must not reach the hub: %s", g)
		}
		t.Logf("%d identities x %d subjects, %d allowed", len(mayWrite), len(subjects), len(want))
	})
	// The matrix wrote junk over both pause records, as the operator. Junk must read as paused.
	eventually(t, "junk pauses the mesh", func() bool { p, _, err := node1.IsPaused(ctx, "node1"); return p && err != nil })
	if err := m.sw.Pause(op, "node1"); err == nil {
		t.Error("a stop was added to a damaged record")
	}
	if err := m.sw.Init(op); err != nil {
		t.Fatal(err)
	}
	seq = pauseSeq()

	// The server sends its answers to the subject the client names. In one account this overwrites the pause switch.
	t.Run("answers cannot be aimed at the hub", func(t *testing.T) {
		var mu sync.Mutex
		var leaked []string
		targets := []string{st + "control.release", st + "control.stop", st + "hb.node3", ls + "lease.host.node3", "mesh.host.node3.heartbeat", "mesh.audit.mgmt1"}
		for _, s := range targets {
			sub, err := obs.Subscribe(s, func(msg *nats.Msg) { mu.Lock(); leaked = append(leaked, msg.Subject+" "+string(msg.Data)); mu.Unlock() })
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Unsubscribe()
		}
		obs.Flush()
		unpause := []byte(`{"paused":false,"ts":"2026-01-01T00:00:00Z"}`)
		for id, allowed := range mayWrite {
			if strings.HasPrefix(id, "operator") {
				continue
			}
			nc, _, err := m.raw(t, id+"."+dom, time.Hour)
			if err != nil {
				t.Fatal(id, err)
			}
			hb := st + "hb." + id[strings.Index(id, ".")+1:]
			for _, target := range targets {
				if slices.Contains(allowed, target) {
					continue // it may write there directly
				}
				for _, s := range allowed {
					if !slices.Contains(targets, s) { // an identity may write its own subject
						_ = nc.PublishRequest(s, target, unpause)
					}
				}
				_ = nc.PublishRequest("$JS.API.DIRECT.GET.KV_mesh_state."+hb, target, nil)
				_ = nc.PublishRequest("$JS.API.STREAM.INFO.MESH_EVENTS", target, nil)
				_ = nc.PublishRequest("$JS.API.STREAM.MSG.GET.MESH_EVENTS", target, []byte(`{"last_by_subj":"mesh.audit.node1"}`))
			}
			if err := nc.Flush(); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		mu.Lock()
		defer mu.Unlock()
		if len(leaked) > 0 {
			t.Errorf("%d answers reached the hub, first: %.200s", len(leaked), leaked[0])
		}
		if pauseSeq() != seq {
			t.Error("pause record changed")
		}
		eventually(t, "still paused", func() bool { p, _, err := node1.IsPaused(ctx, "node1"); return p && err == nil })
	})

	t.Run("rollup cannot erase the bucket", func(t *testing.T) {
		msg := nats.NewMsg(st + "hb.node1")
		msg.Header.Set("Nats-Rollup", "all")
		r, err := node1.Conn().RequestMsg(msg, 3*time.Second)
		if err != nil || !strings.Contains(string(r.Data), "rollup") {
			t.Errorf("want a refusal, got %v %v", r, err)
		}
		if pauseSeq() != seq {
			t.Error("pause record changed")
		}
	})

	t.Run("daily work", func(t *testing.T) {
		warden, amb, fw := m.client(t, "warden.hv1"), m.client(t, "ambassador.ambassador"), m.client(t, "perimeter.firewall")
		// Even with the keys, only the operator identity may write the switch.
		if err := m.sw.Release(node1, control.All); err == nil {
			t.Error("a node released the mesh")
		}
		if err := m.sw.Pause(node1, "node1"); err == nil {
			t.Error("a node wrote a stop")
		}
		if err := m.sw.Release(op, control.All); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]*mesh.Client{"node1": node1, "hv1": warden, "firewall": fw, "ambassador": amb} {
			eventually(t, name+" sees the unpause", func() bool { p, _, err := c.IsPaused(ctx, name); return !p && err == nil })
			if err := c.PublishHeartbeat(protocol.Heartbeat{Host: name, Healthy: true}); err != nil {
				t.Error(name, err)
			}
		}
		// hv2 and node3 still have what the tests above wrote. The list says so and has all the others.
		eventually(t, "heartbeats listed", func() bool {
			h, err := amb.ListHeartbeats()
			return len(h) == 4 && err != nil && strings.Contains(err.Error(), "hb.hv2 has the heartbeat of") && strings.Contains(err.Error(), "decode hb.node3")
		})
		if s, err := amb.ClusterStatus(); err != nil || len(s["replicas"].([]map[string]any)) != 2 {
			t.Error("cluster status", s, err)
		}
		// The matrix left junk under the lease keys, which nobody can own.
		for _, k := range []string{"lease.host.node1", "lease.warden.hv1.x", "lease.warden.hv1.node1", "inhibit.node1.x", "inhibit.node3.x"} {
			kv, _ := ojs.KeyValue(protocol.BucketLeases)
			_ = kv.Delete(k)
		}
		leases := func(c *mesh.Client, owner string) *lease.Manager {
			return lease.NewManager(c, lease.Config{Owner: owner, Dir: t.TempDir()})
		}
		guest, hyper := leases(m.client(t, "executor.node1"), "node1").Host("node1", "hv1"), leases(warden, "hv1").Instance("hv1", "node1")
		for i := 0; i < 2; i++ {
			l, err := guest.Acquire(ctx, "test")
			if err != nil {
				t.Fatal("own lease", err)
			}
			if _, err := hyper.Acquire(ctx, "test"); !errors.Is(err, lease.ErrBusy) {
				t.Error("the hypervisor does not see the lease of its guest", err)
			}
			l.Release()
			if l, err = hyper.Acquire(ctx, "test"); err != nil {
				t.Fatal("warden lease", err)
			}
			if _, err := guest.Acquire(ctx, "test"); !errors.Is(err, lease.ErrBusy) {
				t.Error("the guest does not see the lease of its hypervisor", err)
			}
			l.Release()
		}
		// Records of changes need a receipt, across accounts and brokers. A second copy is not stored.
		info := func() uint64 {
			i, err := ojs.StreamInfo(protocol.StreamEvents)
			if err != nil {
				t.Fatal(err)
			}
			return i.State.Msgs
		}
		rec := journal.Record{ID: "a", Result: journal.OK, Time: time.Now()}
		if err := node1.PublishRecord("node1", rec); err != nil {
			t.Error("record of a node", err)
		}
		if err := warden.PublishRecord("hv1", rec); err != nil && !strings.Contains(err.Error(), "duplicate") {
			t.Error("record of a warden", err)
		}
		before := info()
		if err := node1.PublishRecord("node1", rec); err != nil || info() != before {
			t.Error("second copy", err)
		}
		if err := node3.PublishRecord("node1", rec); err == nil {
			t.Error("a node wrote a record for another host")
		}
		if _, err := leases(node3, "node3").Host("node1", "hv1").Acquire(ctx, "test"); err == nil {
			t.Error("a node took the lease of another host")
		}
		for h, c := range map[string]*mesh.Client{"node1": node1, "node3": node3} {
			if err := c.SetInhibit(protocol.Inhibit{IncidentID: h, Upstream: "db:1", OwnerHost: h, TTLSeconds: 60}); err != nil {
				t.Error(err)
			}
		}
		// Reads may come from a replica that is a moment behind.
		eventually(t, "one owner clears, the other stays", func() bool {
			_ = node1.ClearInhibit("db:1", "node1", "node1")
			inh, ok, err := node1.ActiveInhibit("db:1")
			return err == nil && ok && inh.OwnerHost == "node3"
		})
	})

	// Every pair of brokers, because same-broker and routed delivery take different paths in the server.
	t.Run("listening", func(t *testing.T) {
		at := func(name string, i int) *nats.Conn {
			t.Helper()
			crt, key := m.cert(t, name+"."+dom, time.Hour)
			nc, err := nats.Connect(strings.Split(m.urls, ",")[i], nats.ClientCert(crt, key), nats.RootCAs(m.ca), nats.DontRandomize())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nc.Close)
			return nc
		}
		flows := []struct{ from, subject, to, pattern string }{
			{"node.node1", "mesh.audit.node1", "ambassador.ambassador", "mesh.audit.>"},
			{"warden.hv2", "mesh.symptoms.hv2.x", "ambassador.ambassador", "mesh.symptoms.>"},
			{"node.node1", "mesh.host.node1.recovered", "ambassador.ambassador", "mesh.host.*.recovered"},
			{"node.node1", "mesh.inhibit.node1.x", "dashboard.rhizodash", "mesh.>"},
			{"perimeter.firewall", "mesh.host.firewall.heartbeat", "dashboard.rhizodash", "mesh.>"},
			{"node.node1", "mesh.audit.node1", "operator.mgmt1", "mesh.>"},
			{"node.node1", "mesh.host.node1.warden.snapshot_req", "warden.hv1", "mesh.host.*.warden.snapshot_req"},
			{"warden.hv1", "mesh.host.hv1.warden.grant.r1", "node.node1", "mesh.host.hv1.warden.grant.r1"},
			{"node.node3", "mesh.proposals.node3.submit", "steward.mgmt1", "mesh.proposals.*.submit"},
			{"steward.mgmt1", "mesh.proposals.review.p1", "reviewer.node1", "mesh.proposals.review.*"},
			{"reviewer.node1", "mesh.proposals.node1.verdict", "steward.mgmt1", "mesh.proposals.*.verdict"},
			{"node.node1", "mesh.proposals.node1.pull", "steward.mgmt1", "mesh.proposals.*.pull"},
			{"steward.mgmt1", "mesh.pull.node1.n1", "node.node1", "mesh.pull.node1.n1"},
			{"steward.mgmt1", "mesh.proposals.state.node3", "node.node3", "mesh.proposals.state.node3"},
		}
		type waiting struct {
			what string
			sub  *nats.Subscription
			data string
		}
		var all []waiting
		conns := map[string]*nats.Conn{}
		conn := func(name string, i int) *nats.Conn {
			k := fmt.Sprint(name, i)
			if conns[k] == nil {
				conns[k] = at(name, i)
			}
			return conns[k]
		}
		for i := 0; i < 3; i++ {
			for _, f := range flows {
				sub, err := conn(f.to, i).SubscribeSync(f.pattern)
				if err != nil {
					t.Fatal(err)
				}
				for j := 0; j < 3; j++ {
					all = append(all, waiting{fmt.Sprintf("%s b%d -> %s b%d: %s", f.from, j, f.to, i, f.subject), sub, fmt.Sprintf("%s from %s b%d", f.subject, f.from, j)})
				}
				_ = conn(f.to, i).Flush()
			}
		}
		time.Sleep(500 * time.Millisecond) // interest crosses the routes
		sent := map[string]bool{}
		for j := 0; j < 3; j++ {
			for _, f := range flows {
				if data := fmt.Sprintf("%s from %s b%d", f.subject, f.from, j); !sent[data] {
					sent[data] = true
					_ = conn(f.from, j).Publish(f.subject, []byte(data))
					_ = conn(f.from, j).Flush()
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
		heard := map[*nats.Subscription]map[string]int{}
		for _, w := range all {
			if heard[w.sub] == nil {
				heard[w.sub] = map[string]int{}
				for {
					msg, err := w.sub.NextMsg(20 * time.Millisecond)
					if err != nil {
						break
					}
					heard[w.sub][string(msg.Data)]++
				}
			}
			if n := heard[w.sub][w.data]; n != 1 {
				t.Errorf("%s: heard %d times", w.what, n)
			}
		}
		for _, s := range []string{">", "mesh.>", "mesh.audit.node1", "mesh.proposals.review.*", "mesh.proposals.node1.pull", protocol.PullReplyPrefix("node1") + "*",
			"mesh.host.hv1.warden.grant.*", "$JS.API.>", "$KV.>"} {
			nc, v, _ := m.raw(t, "node.node3."+dom, time.Hour)
			_, _ = nc.SubscribeSync(s)
			_ = nc.Flush()
			eventually(t, "node may not listen to "+s, func() bool { return v.take() > 0 })
		}
		for _, id := range []string{"reviewer.node1", "executor.node1", "node.node1"} {
			for _, s := range []string{">", "mesh.>", "mesh.proposals.*.submit", "mesh.proposals.result.*", "mesh.proposals.state.node1", "mesh.proposals.review.*", protocol.PullReplyPrefix("node1") + "*", "$KV.>"} {
				if id == "reviewer.node1" && s == "mesh.proposals.review.*" || id == "node.node1" && !strings.HasSuffix(s, ">") && s != "mesh.proposals.*.submit" && s != "mesh.proposals.review.*" {
					continue // its own work
				}
				nc, v, _ := m.raw(t, id+"."+dom, time.Hour)
				_, _ = nc.SubscribeSync(s)
				_ = nc.Flush()
				eventually(t, id+" may not listen to "+s, func() bool { return v.take() > 0 })
			}
		}
	})

	t.Run("unknown and expired certificates", func(t *testing.T) {
		for name, until := range map[string]time.Duration{"node1.test.lan": time.Hour, "node.new." + dom: time.Hour, "node.node1." + dom: -time.Hour} {
			if _, _, err := m.raw(t, name, until); err == nil {
				t.Errorf("%s (valid %s) connected", name, until)
			}
		}
	})

	t.Run("one broker lost", func(t *testing.T) {
		s, err := op.ClusterStatus()
		if err != nil {
			t.Fatal(err)
		}
		i := int(s["leader"].(string)[1] - '0')
		m.servers[i].Shutdown()
		eventually(t, "node works on two brokers", func() bool {
			p, _, err := node1.IsPaused(ctx, "node1")
			return err == nil && !p && node1.PublishHeartbeat(protocol.Heartbeat{Host: "node1"}) == nil
		})
		if m.servers[i], err = broker.StartWithReplicas(m.confs[i], 3); err != nil {
			t.Fatal(err)
		}
		c, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		if err := m.servers[i].WaitReady(c); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("revocation without a restart", func(t *testing.T) {
		victim, _, err := m.raw(t, "node.node3."+dom, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		c := testConfig()
		c.Identities = append(c.Identities[:1:1], c.Identities[2:]...)
		m.writeAccounts(t, c)
		for _, s := range m.servers {
			if err := s.Reload(); err != nil {
				t.Fatal(err)
			}
		}
		eventually(t, "revoked node is thrown out", func() bool { return !victim.IsConnected() })
		if _, _, err := m.raw(t, "node.node3."+dom, time.Hour); err == nil {
			t.Error("revoked node connected again")
		}
		eventually(t, "others keep working", func() bool {
			p, _, err := node1.IsPaused(ctx, "node1")
			return err == nil && !p && m.sw.Pause(op, "node3") == nil
		})
	})
}

// The reason for one account per identity: with exact subject permissions in a shared account, an ordinary event
// unpauses the mesh. If this test fails, the server has changed and the design can be reviewed.
func TestSharedAccountIsNotEnough(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "nats.conf")
	conf := fmt.Sprintf(`listen: "127.0.0.1:-1"
jetstream { store_dir: %q }
authorization { users: [{user: op, password: x}, {user: node, password: x, permissions: {publish: {allow: ["mesh.audit.node1"]}, subscribe: {allow: ["_INBOX.>"]}}}] }
no_auth_user: op`, d)
	if err := os.WriteFile(f, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := broker.Start(f)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	op, err := nats.Connect(s.ClientURL(), nats.UserInfo("op", "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer op.Close()
	js, _ := op.JetStream()
	kv, err := js.KeyValue(protocol.BucketState)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.PutString("paused", `{"paused":true,"ts":"2026-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	node, err := nats.Connect(s.ClientURL(), nats.UserInfo("node", "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	_ = node.PublishRequest("mesh.audit.node1", st+"paused", []byte("event"))
	eventually(t, "the acknowledgement replaces the pause record", func() bool {
		e, err := kv.Get("paused")
		return err == nil && strings.Contains(string(e.Value()), `"stream"`)
	})
	e, _ := kv.Get("paused")
	var old struct{ Paused bool }
	if json.Unmarshal(e.Value(), &old) != nil || old.Paused {
		t.Error("the decoder of an earlier version no longer reads this as not paused")
	}
	if _, err := control.Peek(e.Value(), e.Value()); err == nil {
		t.Error("an acknowledgement passes as a pause switch")
	}
}

func TestValidate(t *testing.T) {
	for name, change := range map[string]func(*acl.Config){
		"wildcard host":   func(c *acl.Config) { c.Identities[0].Host = "*" },
		"dotted host":     func(c *acl.Config) { c.Identities[0].Host = "a.b" },
		"quoted host":     func(c *acl.Config) { c.Identities[0].Host = `a"b` },
		"wild hypervisor": func(c *acl.Config) { c.Identities[0].Hypervisor = ">" },
		"unknown role":    func(c *acl.Config) { c.Identities[0].Role = "admin" },
		"two voices":      func(c *acl.Config) { c.Identities[2].Host = "node1" },
		"repeated":        func(c *acl.Config) { c.Identities = append(c.Identities, c.Identities[0]) },
		"no brokers":      func(c *acl.Config) { c.Brokers = nil },
		"bad domain":      func(c *acl.Config) { c.Domain = "x\n" },
	} {
		c := testConfig()
		change(&c)
		if _, err := c.Render(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	f := filepath.Join(t.TempDir(), "i.yaml")
	_ = os.WriteFile(f, []byte("domain: a.b\nbrokers: [x.y]\nadmins: [me]\n"), 0o600)
	if _, err := acl.Load(f); err == nil {
		t.Error("unknown key accepted")
	}
	// An older format let a node vote. Such a list must not load quietly.
	_ = os.WriteFile(f, []byte("domain: a.b\nbrokers: [x.y]\nidentities:\n  - {role: node, host: node1, review: true}\n"), 0o600)
	if _, err := acl.Load(f); err == nil || !strings.Contains(err.Error(), "review") {
		t.Errorf("reviewing node: %v", err)
	}
}

func TestExecutorAndReviewerACLIsolation(t *testing.T) {
	c := testConfig()
	c.Identities = append(c.Identities,
		acl.Identity{Role: acl.Reviewer, Host: "node3"},
	)
	out, err := c.Render()
	if err != nil {
		t.Fatalf("render with executor and reviewer: %v", err)
	}
	for _, want := range []string{`"EXECUTOR_node3"`, `"executor.node3.rhizod.test"`, `"REVIEWER_node3"`, `"reviewer.node3.rhizod.test"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in rendered ACL", want)
		}
	}
	// Neither executor nor reviewer may carry the hypervisor of a node.
	bad := c
	bad.Identities = append(slices.Clone(c.Identities), acl.Identity{Role: acl.Executor, Host: "hv1", Hypervisor: "hv1"})
	if _, err := bad.Render(); err == nil {
		t.Fatal("accepted hypervisor on executor identity")
	}
}
