package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

type fakePause struct {
	mu     sync.Mutex
	paused bool
	reason string
	err    error
	calls  int
}

func (p *fakePause) IsPaused(_ context.Context, _ string) (bool, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return p.paused, p.reason, p.err
}

type fakeLeaseStore struct {
	mu    sync.Mutex
	rev   uint64
	recs  map[string][]byte
	revs  map[string]uint64
	calls int
}

func newFakeLeaseStore() *fakeLeaseStore {
	return &fakeLeaseStore{recs: map[string][]byte{}, revs: map[string]uint64{}}
}

func (s *fakeLeaseStore) ReadLease(name string) ([]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.recs[name], s.revs[name], nil
}

func (s *fakeLeaseStore) WriteLease(name string, data []byte, rev uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.revs[name] != rev {
		return 0, lease.ErrConflict
	}
	s.rev++
	s.recs[name] = append([]byte(nil), data...)
	s.revs[name] = s.rev
	return s.rev, nil
}

type fakeActuator struct {
	mu       sync.Mutex
	restarts []string
	reloads  []string
	statuses []string
	failErr  error
}

func (a *fakeActuator) Status(_ context.Context, unit string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.statuses = append(a.statuses, unit)
	return "active", a.failErr
}

func (a *fakeActuator) Restart(_ context.Context, unit string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.restarts = append(a.restarts, unit)
	return a.failErr
}

func (a *fakeActuator) Reload(_ context.Context, unit string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reloads = append(a.reloads, unit)
	return a.failErr
}

func (a *fakeActuator) Settled(_ context.Context, _ string) (string, error) {
	return "active", nil
}

type testKeys map[string]struct {
	priv  ed25519.PrivateKey
	roles []string
}

func (k testKeys) Key(host, role string) (ed25519.PublicKey, bool) {
	v, ok := k[host]
	if !slices.Contains(v.roles, role) {
		return nil, ok
	}
	return v.priv.Public().(ed25519.PublicKey), true
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	k := testKeys{}
	for host, role := range map[string]string{"mgmt1": envelope.Steward, "node1": envelope.Node} {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		k[host] = struct {
			priv  ed25519.PrivateKey
			roles []string
		}{priv, []string{role}}
	}
	return k
}

const testRepoPath = "hosts/node1/db.conf"

// approve signs content for the target file of the harness, as the Steward does.
func (h *harness) approve(t *testing.T, content []byte) *envelope.FileApproval {
	t.Helper()
	a, err := envelope.NewSigner("mgmt1", envelope.Steward, h.keys["mgmt1"].priv).ApproveFile("node1", testRepoPath, "c0ffee", content)
	if err != nil {
		t.Fatal(err)
	}
	return &a
}

func (h *harness) apply(t *testing.T, content []byte, a *envelope.FileApproval) Response {
	t.Helper()
	sum := sha256.Sum256(content)
	resp, err := h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpApplyManagedFile,
		ResourceID: "host:node1/file:" + h.target,
		Params: Params{
			LocalPath:      h.target,
			ContentB64:     base64.StdEncoding.EncodeToString(content),
			ExpectedSHA256: hex.EncodeToString(sum[:]),
			ApprovalBundle: a,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

type harness struct {
	dir    string
	sock   string
	srv    *Server
	client *Client
	pause  *fakePause
	store  *fakeLeaseStore
	act    *fakeActuator
	fence  string
	target string
	keys   testKeys
}

func startHarness(t *testing.T, mode authority.Mode, uids []uint32) *harness {
	t.Helper()
	// Keep Unix socket paths short (<104 bytes on BSD/Linux).
	sockRoot, err := os.MkdirTemp("/tmp", "rhizod-exec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockRoot) })
	runDir := filepath.Join(sockRoot, "run")
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	targetDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(targetDir, "db.conf")
	fenceDir := filepath.Join(dir, "fence")
	sockPath := filepath.Join(runDir, "exec.sock")

	keys := newTestKeys(t)
	fp := &fakePause{}
	st := newFakeLeaseStore()
	act := &fakeActuator{}
	mgr := lease.NewManager(st, lease.Config{Owner: "node1", Dir: fenceDir, TTL: 250 * time.Millisecond})

	srv, err := NewServer(Config{
		Host:          "node1",
		Hypervisor:    "hv2",
		SocketPath:    sockPath,
		AllowedUIDs:   uids,
		CooldownSec:   1,
		MaxPerHour:    10,
		AllowUnits:    []UnitPolicy{{Name: "demo-db.service", AllowReload: true}, {Name: "no-reload.service", AllowReload: false}},
		AllowFiles:    []FilePolicy{{LocalPath: targetFile, RepoPath: testRepoPath, Mode: "0640", RestartUnit: "demo-db.service"}},
		FenceDir:      fenceDir,
		RedactMarkers: []string{"SECRET_MARKER_XYZ"},
	}, Deps{
		Keys:     keys,
		Gate:     authority.New("execd", mode),
		Pause:    fp,
		Budget:   budget.Open(filepath.Join(dir, "budgets.json")),
		Resource: mgr.Host("node1", "hv2"),
		Actuator: act,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Lstat(sockPath); err == nil {
			break
		}
	}

	return &harness{
		dir:    dir,
		sock:   sockPath,
		srv:    srv,
		client: NewClient(sockPath),
		pause:  fp,
		store:  st,
		act:    act,
		fence:  fenceDir,
		target: targetFile,
		keys:   keys,
	}
}

// At the privileged executor boundary: Disabled, Observe and Shadow refuse all mutations before touching
// pause, budgets, leases, journal or actuators. Enforce executes and journals every allowed step.
func TestExecutorModes(t *testing.T) {
	myUID := []uint32{uint32(os.Getuid())}
	content := []byte("MODE=ok\n")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])

	for _, mode := range []authority.Mode{authority.Disabled, authority.Observe, authority.Shadow} {
		t.Run(string(mode), func(t *testing.T) {
			h := startHarness(t, mode, myUID)
			for _, req := range []Request{
				{
					ActionID:   protocol.NewIncidentID(),
					IncidentID: protocol.NewIncidentID(),
					Operation:  OpRestartUnit,
					ResourceID: "host:node1/unit:demo-db.service",
					Params:     Params{Unit: "demo-db.service"},
				},
				{
					ActionID:   protocol.NewIncidentID(),
					IncidentID: protocol.NewIncidentID(),
					Operation:  OpReloadUnit,
					ResourceID: "host:node1/unit:demo-db.service",
					Params:     Params{Unit: "demo-db.service"},
				},
				{
					ActionID:   protocol.NewIncidentID(),
					IncidentID: protocol.NewIncidentID(),
					Operation:  OpApplyManagedFile,
					ResourceID: "host:node1/file:" + h.target,
					Params: Params{
						LocalPath:      h.target,
						ContentB64:     base64.StdEncoding.EncodeToString(content),
						ExpectedSHA256: digest,
						ApprovalBundle: h.approve(t, content),
					},
				},
			} {
				resp, err := h.client.Call(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if resp.Allowed || resp.Status != "denied" || resp.Reason != "mode" {
					t.Fatalf("mode %s allowed or wrong reason: %+v", mode, resp)
				}
			}
			// Zero pause queries, zero lease operations, zero actuator calls, zero journal entries, file untouched.
			if h.pause.calls != 0 || h.store.calls != 0 || len(h.act.restarts) != 0 || len(h.act.reloads) != 0 {
				t.Fatalf("passive mode touched state: pause=%d store=%d restarts=%v reloads=%v",
					h.pause.calls, h.store.calls, h.act.restarts, h.act.reloads)
			}
			if _, err := os.Stat(journal.File(h.fence)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("passive mode wrote journal: %v", err)
			}
			if _, err := os.Stat(h.target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("passive mode wrote target file: %v", err)
			}

			// Read-only unit status is denied in Disabled, allowed in Observe/Shadow without leases.
			readResp, err := h.client.Call(context.Background(), Request{
				ActionID:   protocol.NewIncidentID(),
				IncidentID: protocol.NewIncidentID(),
				Operation:  OpReadUnitStatus,
				ResourceID: "host:node1/unit:demo-db.service",
				Params:     Params{Unit: "demo-db.service"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if mode == authority.Disabled {
				if readResp.Allowed || readResp.Reason != "mode" {
					t.Fatalf("disabled mode allowed read: %+v", readResp)
				}
			} else if !readResp.Allowed || readResp.State != "active" || h.store.calls != 0 {
				t.Fatalf("observe/shadow read failed or took lease: %+v store=%d", readResp, h.store.calls)
			}
		})
	}

	// Positive control under Enforce: file is written, paired unit restarted, and journal records Started + OK.
	h := startHarness(t, authority.Enforce, myUID)
	resp, err := h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpApplyManagedFile,
		ResourceID: "host:node1/file:" + h.target,
		Params: Params{
			LocalPath:      h.target,
			ContentB64:     base64.StdEncoding.EncodeToString(content),
			ExpectedSHA256: "sha256:" + digest,
			ApprovalBundle: h.approve(t, content),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Allowed || resp.Status != "ok" {
		t.Fatalf("enforce apply failed: %+v", resp)
	}
	written, err := os.ReadFile(h.target)
	if err != nil || string(written) != string(content) {
		t.Fatalf("target content mismatch: %q err=%v", string(written), err)
	}
	if len(h.act.restarts) != 1 || h.act.restarts[0] != "demo-db.service" {
		t.Fatalf("expected paired restart, got %v", h.act.restarts)
	}
	var records []journal.Record
	if err := journal.Open(journal.File(h.fence)).Send(func(r journal.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Result != journal.Started || records[1].Result != journal.OK {
		t.Fatalf("expected [started, ok] in journal, got %+v", records)
	}
}

// Wrong peer UID over AF_UNIX is rejected by SO_PEERCRED/LOCAL_PEERCRED, and cross-host or protected
// targets are contained even under Enforce.
func TestPeerCredentialAndHostContainment(t *testing.T) {
	otherUID := uint32(os.Getuid()) + 1
	hDenied := startHarness(t, authority.Enforce, []uint32{otherUID})
	resp, err := hDenied.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpRestartUnit,
		ResourceID: "host:node1/unit:demo-db.service",
		Params:     Params{Unit: "demo-db.service"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Allowed || resp.Reason != "peer_uid" || len(hDenied.act.restarts) != 0 {
		t.Fatalf("expected peer_uid denial, got %+v restarts=%v", resp, hDenied.act.restarts)
	}

	// Authorized peer UID still cannot escape host scope, allowlists or protected T3 denylists.
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	badCases := []struct {
		name       string
		op         string
		res        string
		params     Params
		wantReason string
	}{
		{
			name:       "foreign host",
			op:         OpRestartUnit,
			res:        "host:node3/unit:demo-db.service",
			params:     Params{Unit: "demo-db.service"},
			wantReason: "resource",
		},
		{
			name:       "protected broker unit",
			op:         OpRestartUnit,
			res:        "host:node1/unit:rhizod-broker.service",
			params:     Params{Unit: "rhizod-broker.service"},
			wantReason: "protected_unit",
		},
		{
			name:       "protected sshd unit",
			op:         OpRestartUnit,
			res:        "host:node1/unit:sshd.service",
			params:     Params{Unit: "sshd.service"},
			wantReason: "protected_unit",
		},
		{
			name:       "unallowlisted unit",
			op:         OpRestartUnit,
			res:        "host:node1/unit:nginx.service",
			params:     Params{Unit: "nginx.service"},
			wantReason: "allowlist",
		},
		{
			name:       "reload disabled for unit",
			op:         OpReloadUnit,
			res:        "host:node1/unit:no-reload.service",
			params:     Params{Unit: "no-reload.service"},
			wantReason: "allowlist",
		},
		{
			name:       "protected execd config file",
			op:         OpApplyManagedFile,
			res:        "host:node1/file:/etc/rhizod/execd.yaml",
			params:     Params{LocalPath: "/etc/rhizod/execd.yaml"},
			wantReason: "protected_path",
		},
		{
			name:       "protected shadow file",
			op:         OpApplyManagedFile,
			res:        "host:node1/file:/etc/shadow",
			params:     Params{LocalPath: "/etc/shadow"},
			wantReason: "protected_path",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := h.client.Call(context.Background(), Request{
				ActionID:   protocol.NewIncidentID(),
				IncidentID: protocol.NewIncidentID(),
				Operation:  tc.op,
				ResourceID: tc.res,
				Params:     tc.params,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got.Allowed || got.Reason != tc.wantReason {
				t.Fatalf("got %+v, want denial %q", got, tc.wantReason)
			}
		})
	}
	if len(h.act.restarts) != 0 || len(h.act.reloads) != 0 {
		t.Fatalf("unexpected actuator executions: restarts=%v reloads=%v", h.act.restarts, h.act.reloads)
	}
}

// Adversarial socket payloads, shell metacharacters, symlink chains, pause/cooldown and error redaction.
func TestAdversarialSocketInputsAndSymlinkTraversal(t *testing.T) {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})

	rawSend := func(payload []byte) Response {
		t.Helper()
		conn, err := net.DialTimeout("unix", h.sock, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write(payload)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		var resp Response
		buf := make([]byte, 8192)
		n, _ := conn.Read(buf)
		if err := readJSON(buf[:n], &resp); err != nil {
			t.Fatalf("decode raw response %q: %v", string(buf[:n]), err)
		}
		return resp
	}

	// 1. Unknown JSON field, trailing JSON, NUL byte, and >64 KiB flood are rejected at framing.
	for name, raw := range map[string][]byte{
		"unknown_field": []byte(`{"schema_version":1,"evil":true}`),
		"trailing_json": []byte(`{"schema_version":1}{"extra":1}`),
		"nul_byte":      append([]byte(`{"schema_version":1}`), 0),
		"oversized":     []byte(`{"schema_version":1,"evidence_digest":"` + strings.Repeat("a", MaxRequestBytes+10) + `"}`),
	} {
		resp := rawSend(raw)
		if resp.Allowed || resp.Status != "denied" {
			t.Fatalf("%s accepted: %+v", name, resp)
		}
	}

	// 2. Shell metacharacters in unit name are rejected before reaching the actuator.
	injUnit := "demo-db.service;touch /tmp/pwn.service"
	resp, err := h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpRestartUnit,
		ResourceID: "host:node1/unit:" + injUnit,
		Params:     Params{Unit: injUnit},
	})
	if err != nil || resp.Allowed || resp.Reason != "unit" {
		t.Fatalf("expected metacharacter unit rejection, got %+v err=%v", resp, err)
	}

	// 3. Leaf symlink at allowlisted file target is refused by O_NOFOLLOW + Fstatat; real victim file untouched.
	victim := filepath.Join(h.dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, h.target); err != nil {
		t.Fatal(err)
	}
	payload := []byte("overwritten\n")
	sum := sha256.Sum256(payload)
	resp, err = h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpApplyManagedFile,
		ResourceID: "host:node1/file:" + h.target,
		Params: Params{
			LocalPath:      h.target,
			ContentB64:     base64.StdEncoding.EncodeToString(payload),
			ExpectedSHA256: hex.EncodeToString(sum[:]),
			ApprovalBundle: h.approve(t, payload),
		},
	})
	if err != nil || resp.Status != "failed" {
		t.Fatalf("expected leaf symlink failure, got %+v err=%v", resp, err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "original\n" {
		t.Fatalf("symlink traversal overwrote victim: %q", string(got))
	}
	_ = os.Remove(h.target)

	// 4. Parent directory symlink in target path is refused by component-by-component O_NOFOLLOW walk.
	confDir := filepath.Dir(h.target)
	realDir := confDir + ".real"
	if err := os.Rename(confDir, realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, confDir); err != nil {
		t.Fatal(err)
	}
	if werr := writeFileNoSymlink(h.target, payload, 0o640); werr == nil {
		t.Fatal("expected parent directory symlink to be rejected")
	}
	_ = os.Remove(confDir)
	if err := os.Rename(realDir, confDir); err != nil {
		t.Fatal(err)
	}

	// 5. Pause switch blocks execution; actuator error leaking secret/canary is scrubbed in IPC response.
	h.pause.mu.Lock()
	h.pause.paused, h.pause.reason = true, "operator maintenance"
	h.pause.mu.Unlock()
	resp, err = h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpRestartUnit,
		ResourceID: "host:node1/unit:demo-db.service",
		Params:     Params{Unit: "demo-db.service"},
	})
	if err != nil || resp.Allowed || resp.Reason != "paused" {
		t.Fatalf("expected pause denial, got %+v err=%v", resp, err)
	}

	h.pause.mu.Lock()
	h.pause.paused, h.pause.reason = false, ""
	h.pause.mu.Unlock()
	time.Sleep(1100 * time.Millisecond) // the restart with the file above counts for the unit
	h.act.failErr = errors.New("unit leaked password=topSecretValue and SECRET_MARKER_XYZ")
	resp, err = h.client.Call(context.Background(), Request{
		ActionID:   protocol.NewIncidentID(),
		IncidentID: protocol.NewIncidentID(),
		Operation:  OpRestartUnit,
		ResourceID: "host:node1/unit:demo-db.service",
		Params:     Params{Unit: "demo-db.service"},
	})
	if err != nil || resp.Status != "failed" {
		t.Fatalf("expected failed status, got %+v err=%v", resp, err)
	}
	if strings.Contains(resp.Detail, "topSecretValue") || strings.Contains(resp.Detail, "SECRET_MARKER_XYZ") {
		t.Fatalf("response detail leaked secret/canary: %q", resp.Detail)
	}
}

func TestSocketDirectorySafety(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "rhizod-sockdir-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)

	// World-writable socket parent directory is refused even with sticky bit.
	worldDir := filepath.Join(base, "world")
	if err := os.MkdirAll(worldDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(worldDir, 0o1777)
	if err := verifySocketDir(filepath.Join(worldDir, "exec.sock")); err == nil {
		t.Fatal("accepted world-writable socket directory")
	}

	// Symlinked socket parent directory is refused.
	goodDir := filepath.Join(base, "good")
	if err := os.MkdirAll(goodDir, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(goodDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := verifySocketDir(filepath.Join(linkDir, "exec.sock")); err == nil {
		t.Fatal("accepted symlinked socket directory")
	}

	// Private real directory succeeds.
	if err := verifySocketDir(filepath.Join(goodDir, "exec.sock")); err != nil {
		t.Fatalf("rejected safe socket directory: %v", err)
	}

	// Concurrent callers serialize safely over the socket.
	h := startHarness(t, authority.Observe, []uint32{uint32(os.Getuid())})
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, cerr := h.client.Call(context.Background(), Request{
				ActionID:   protocol.NewIncidentID(),
				IncidentID: protocol.NewIncidentID(),
				Operation:  OpReadUnitStatus,
				ResourceID: "host:node1/unit:demo-db.service",
				Params:     Params{Unit: "demo-db.service"},
			})
			if cerr == nil && r.Allowed && r.State == "active" {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 8 {
		t.Fatalf("expected 8 concurrent status reads, got %d", okCount.Load())
	}
	if !strings.Contains(h.srv.Metrics(), "rhizod_execd_requests_total") {
		t.Fatalf("missing execd request metrics:\n%s", h.srv.Metrics())
	}
}

func TestRequirePeerApproval(t *testing.T) {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	h.srv.cfg.RequirePeerApproval = true
	_, rPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.keys["node3"] = struct {
		priv  ed25519.PrivateKey
		roles []string
	}{rPriv, []string{envelope.Reviewer}}
	content := []byte("PORT=9000\n")

	// Missing Peer approval must be refused when RequirePeerApproval is enabled.
	a := h.approve(t, content)
	resp := h.apply(t, content, a)
	if resp.Allowed || resp.Reason != "peer_unsigned" {
		t.Fatalf("expected peer_unsigned denial, got %+v", resp)
	}

	// Valid Reviewer co-signature must be accepted.
	pa, err := envelope.NewSigner("node3", envelope.Reviewer, rPriv).ApproveFilePeer("node1", testRepoPath, "c0ffee", content)
	if err != nil {
		t.Fatal(err)
	}
	a.Peer = &pa
	resp = h.apply(t, content, a)
	if !resp.Allowed {
		t.Fatalf("expected valid peer-approved apply to succeed, got %+v", resp)
	}
}

// A co-signature lives long. An older reviewed content still does not come back with it, unless that takes the newest change back.
func TestReviewedContentDoesNotComeBack(t *testing.T) {
	h := startHarness(t, authority.Enforce, []uint32{uint32(os.Getuid())})
	h.srv.cfg.RequirePeerApproval, h.srv.cfg.CooldownSec, h.srv.cfg.MaxPerHour = true, 0, 100
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.keys["node3"] = struct {
		priv  ed25519.PrivateKey
		roles []string
	}{key, []string{envelope.Reviewer}}
	reviewer := envelope.NewSigner("node3", envelope.Reviewer, key)
	type signed struct{ do, undo envelope.PeerApproval }
	change := func(before, after string) (s signed) {
		t.Helper()
		time.Sleep(2 * time.Millisecond) // the order goes by the time
		if s.do, s.undo, err = reviewer.ApproveChangePeer("node1", testRepoPath, "c0ffee", []byte(before), []byte(after)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	ab, bc := change("a\n", "b\n"), change("b\n", "c\n")
	cd := change("c\n", "d\n")
	step := func(name, content string, p envelope.PeerApproval, want string) {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		a := h.approve(t, []byte(content)) // always a fresh word of the Steward
		a.Peer = &p
		if r := h.apply(t, []byte(content), a); r.Allowed != (want == "") || want != "" && r.Reason != "approval_"+want {
			t.Fatalf("%s: %+v, want %q", name, r, want)
		}
	}
	// The host was away for a day. Before, that was the end of the co-signature.
	old := envelope.PeerApproval{V: envelope.Version, Host: "node1", RepoPath: testRepoPath, SHA256: ab.undo.SHA256, Commit: "c0ffee", From: "node3", Issued: time.Now().Add(-24 * time.Hour).UnixMilli()}
	old.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, envelope.Canonical("rhizod/file-peer-approval",
		strconv.Itoa(old.V), old.Host, old.RepoPath, old.SHA256, old.Commit, old.From, strconv.FormatInt(old.Issued, 10))))
	step("reviewed a day ago", "a\n", old, "")
	step("first change", "b\n", ab.do, "")
	step("reviewed a day ago, and again after a newer one", "a\n", old, "peer_older")
	step("drift", "b\n", ab.do, "")
	step("second change", "c\n", bc.do, "")
	step("the first one again", "b\n", ab.do, "peer_older")
	step("undo of the first one", "a\n", ab.undo, "peer_older")
	h.srv.used = &approvals{path: h.srv.used.path} // after a restart
	step("the first one after a restart", "b\n", ab.do, "peer_older")
	step("undo", "b\n", bc.undo, "")
	step("drift after the undo", "b\n", bc.undo, "")
	step("what was taken back", "c\n", bc.do, "peer_older")
	step("the first one after the undo", "b\n", ab.do, "peer_older")
	step("a new change", "d\n", cd.do, "")
	step("the undo from before", "b\n", bc.undo, "peer_older")
}

func readJSON(data []byte, out *Response) error {
	return json.NewDecoder(strings.NewReader(strings.TrimSpace(string(data)))).Decode(out)
}
