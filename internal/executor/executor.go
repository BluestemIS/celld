// Package executor implements the narrow root-owned local IPC actuator for the unprivileged roles.
//
// Unprivileged roles connect over a Unix domain socket whose kernel peer credentials
// (SO_PEERCRED on Linux, LOCAL_PEERCRED on FreeBSD) must match an explicitly configured UID.
// Every mutating operation independently enforces the authority ceiling, the pause switch
// and durable budget, the host lease and the journal before executing any
// typed side effect. No shell strings, arbitrary paths or caller-supplied environment variables exist.
package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/hyper"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

// Operations in the closed executor catalog.
const (
	OpReadUnitStatus   = "read_unit_status"
	OpRestartUnit      = "restart_unit"
	OpReloadUnit       = "reload_unit"
	OpApplyManagedFile = "apply_managed_file"
	OpUpdatePackages   = "update_packages"
	OpRestartHost      = "restart_host"
	OpCleanEphemeral   = "clean_ephemeral"
)

const (
	SchemaVersion      = 1
	MaxRequestBytes    = 64 * 1024
	MaxManagedFileSize = 32 * 1024
	defaultTimeout     = 15 * time.Second
	maxTimeout         = 2 * time.Minute
	answerTime         = 5 * time.Second // to send the answer after a request has used all its time
	// maxAfterRepair limits the restarts in an hour that a caller may have beyond the limit of the unit.
	maxAfterRepair = 2
	// UpdateUnit installs the updates of the host. What it runs is in git, and no caller can add to it. As a unit of its own
	// it goes on when the executor stops: half an installation is worse than one that nobody watches.
	UpdateUnit    = "rhizod-update.service"
	updateTimeout = 45 * time.Minute
	maxUpdates    = 2 // in 20 hours
)

var (
	uuidV7Re   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	unitNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+\.service$`)
	sha256Re   = regexp.MustCompile(`^(?:sha256:)?([0-9a-f]{64})$`)

	// Protected units that no autonomous executor request may ever restart or reload, even if misconfigured.
	deniedUnitPrefixes = []string{
		"rhizod",
		"sshd",
		"ssh.",
		"firewalld",
		"nftables",
		"iptables",
		"systemd-",
		"incus",
		"step-ca",
	}

	// Protected filesystem prefixes and markers that apply_managed_file always rejects.
	deniedPathFragments = []string{
		"/etc/rhizod/",
		"/usr/local/etc/rhizod/",
		"/var/lib/rhizod/",
		"/var/db/rhizod/",
		"/etc/ssh/",
		"/etc/pam.d/",
		"/etc/sudoers",
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/passwd",
		"/etc/pf.conf",
		"/etc/rc.conf",
		"/root/",
		"/.ssh/",
		"/.ansible/",
	}
)

// PeerCred holds kernel-verified Unix socket caller credentials.
type PeerCred struct {
	PID int
	UID uint32
	GID uint32
}

// UnitPolicy allowlists one local service unit.
type UnitPolicy struct {
	Name        string `yaml:"name"`
	AllowReload bool   `yaml:"allow_reload,omitempty"`
}

// FilePolicy allowlists one local managed configuration file.
type FilePolicy struct {
	LocalPath   string `yaml:"local_path"`
	RepoPath    string `yaml:"repo_path"` // the file under hosts/<host>/ that the Steward must have approved
	Mode        string `yaml:"mode,omitempty"`
	RestartUnit string `yaml:"restart_unit,omitempty"`
}

// perm is the mode of the file. 0 means that the file keeps the one it has.
func (fp FilePolicy) perm() (os.FileMode, error) {
	m := strings.TrimSpace(fp.Mode)
	if m == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(m, 8, 32)
	if err != nil || v == 0 || v > 0o777 {
		return 0, errors.New("not a file mode")
	}
	return os.FileMode(v), nil
}

// Config configures `rhizod execd`.
type Config struct {
	Host                string       `yaml:"host"`
	Hypervisor          string       `yaml:"hypervisor,omitempty"`
	SocketPath          string       `yaml:"socket_path,omitempty"`
	AllowedUIDs         []uint32     `yaml:"allowed_uids"`
	BudgetFile          string       `yaml:"budget_file,omitempty"`
	FenceDir            string       `yaml:"fence_dir,omitempty"`
	MetricsFile         string       `yaml:"metrics_file,omitempty"`
	TrustedKeys         string       `yaml:"trusted_keys_file,omitempty"` // needed with allow_files
	CooldownSec         int          `yaml:"cooldown_sec,omitempty"`
	MaxPerHour          int          `yaml:"max_per_hour,omitempty"`
	AllowUnits          []UnitPolicy `yaml:"allow_units,omitempty"`
	AllowFiles          []FilePolicy `yaml:"allow_files,omitempty"`
	RequirePeerApproval bool         `yaml:"require_peer_approval,omitempty"` // the reviewer must have signed the files too
	// DenyUnits (prefixes) and DenyPaths (directories or files) add to what no request may touch. They win over allow_*.
	DenyUnits     []string      `yaml:"deny_units,omitempty"`
	DenyPaths     []string      `yaml:"deny_paths,omitempty"`
	RedactMarkers []string      `yaml:"redact_markers,omitempty"`
	SelfUpdate    *UpdatePolicy `yaml:"self_update,omitempty"` // without it, this host does not update itself
	NATS          mesh.Config   `yaml:"nats,omitempty"`
}

// UpdatePolicy allows the updates of the host, in a window of the local day.
type UpdatePolicy struct {
	WindowStart string `yaml:"window_start"`
	WindowEnd   string `yaml:"window_end"`
	// Restart lets the host restart too, when its own scan says that updates need it. The executor reads the scan itself.
	Restart  bool     `yaml:"restart,omitempty"`
	ScanFile string   `yaml:"scan_file,omitempty"`
	Group    []string `yaml:"group,omitempty"` // hosts that must not be down together, this one included
	// RestartDays limits the restarts to these days of the week. Empty: any day.
	RestartDays []string `yaml:"restart_days,omitempty"`
	// Hypervisor is for a host whose guests go down with it. Then everything in hypervisor.go must hold too.
	Hypervisor *HypervisorPolicy `yaml:"hypervisor,omitempty"`
}

func (u UpdatePolicy) open(t time.Time) (bool, error) {
	return selfcare.Config{WindowStart: u.WindowStart, WindowEnd: u.WindowEnd}.InWindow(t)
}

// Updater is an actuator that can start UpdateUnit and wait for its end.
type Updater interface {
	Update(ctx context.Context) error
}

// Params carries typed operation parameters. Unknown JSON fields are rejected.
type Params struct {
	Unit           string `json:"unit,omitempty"`
	AfterRepair    bool   `json:"after_repair,omitempty"` // restart_unit: belongs to a repair session
	LocalPath      string `json:"local_path,omitempty"`
	ContentB64     string `json:"content_b64,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`

	// ApprovalBundle comes from the Steward, with the state of the host.
	ApprovalBundle *envelope.FileApproval `json:"approval_bundle,omitempty"`
}

// Request is a single local IPC request over exec.sock.
type Request struct {
	SchemaVersion  int    `json:"schema_version"`
	ActionID       string `json:"action_id"`
	IncidentID     string `json:"incident_id"`
	Operation      string `json:"operation"`
	ResourceID     string `json:"resource_id"`
	Params         Params `json:"params"`
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	DeadlineMS     int    `json:"deadline_ms,omitempty"`
}

// Response is returned over exec.sock for one Request.
type Response struct {
	Allowed    bool   `json:"allowed"`
	Status     string `json:"status"` // ok | denied | failed
	Reason     string `json:"reason,omitempty"`
	ActionID   string `json:"action_id,omitempty"`
	State      string `json:"state,omitempty"`
	Detail     string `json:"detail,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// PauseChecker verifies leader-backed pause and quorum state (satisfied by *mesh.Client).
type PauseChecker interface {
	IsPaused(ctx context.Context, host string) (bool, string, error)
}

// UnitActuator performs typed service actions without a shell.
type UnitActuator interface {
	Status(ctx context.Context, unit string) (string, error)
	Restart(ctx context.Context, unit string) error
	Reload(ctx context.Context, unit string) error
	Settled(ctx context.Context, unit string) (string, error)
}

// Deps bundles injectable runtime dependencies for Server.
type Deps struct {
	Gate     *authority.Gate
	Pause    PauseChecker
	Budget   *budget.Ledger
	Resource *lease.Resource
	Actuator UnitActuator
	Keys     envelope.Keys // who may approve files. Without it no file is written
}

type metricKey struct{ op, status, reason string }

// Server handles authenticated Unix-socket requests for one host.
type Server struct {
	cfg      Config
	deps     Deps
	units    map[string]UnitPolicy
	files    map[string]FilePolicy
	used     *approvals
	scrubber *redact.Scrubber

	mu     sync.Mutex
	counts map[metricKey]uint64

	leases *lease.Manager // set by Open
	mesh   Mesh
	facts  hyper.Reader // only for a hypervisor
}

// NewServer validates cfg and constructs an executor Server.
func NewServer(cfg Config, deps Deps) (*Server, error) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" {
		return nil, errors.New("executor: host is required")
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = defaultSocketPath
	}
	if len(cfg.AllowedUIDs) == 0 {
		return nil, errors.New("executor: allowed_uids must name at least one unprivileged caller UID")
	}
	if cfg.CooldownSec <= 0 {
		cfg.CooldownSec = 30
	}
	if cfg.MaxPerHour <= 0 {
		cfg.MaxPerHour = 6
	}
	if deps.Actuator == nil {
		deps.Actuator = defaultUnitActuator()
	}

	units := make(map[string]UnitPolicy, len(cfg.AllowUnits))
	for _, u := range cfg.AllowUnits {
		name := strings.TrimSpace(u.Name)
		if !unitNameRe.MatchString(name) {
			return nil, fmt.Errorf("executor: invalid allow_units entry %q", u.Name)
		}
		u.Name = name
		units[name] = u
	}

	if cfg.SelfUpdate != nil {
		if _, err := cfg.SelfUpdate.open(time.Now()); err != nil {
			return nil, fmt.Errorf("executor: self_update: %w", err)
		}
		if err := cfg.SelfUpdate.check(cfg.Host); err != nil {
			return nil, fmt.Errorf("executor: self_update: %w", err)
		}
	}

	for _, u := range cfg.DenyUnits {
		if strings.TrimSpace(u) == "" || strings.TrimSpace(u) != u {
			return nil, fmt.Errorf("executor: invalid deny_units entry %q", u)
		}
	}
	for _, p := range cfg.DenyPaths {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("executor: deny_paths entry %q is not absolute", p)
		}
	}

	files := make(map[string]FilePolicy, len(cfg.AllowFiles))
	for _, fp := range cfg.AllowFiles {
		p := strings.TrimSpace(fp.LocalPath)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return nil, fmt.Errorf("executor: non-canonical allow_files entry %q", fp.LocalPath)
		}
		if fp.RestartUnit != "" && !unitNameRe.MatchString(fp.RestartUnit) {
			return nil, fmt.Errorf("executor: invalid restart_unit %q on %q", fp.RestartUnit, p)
		}
		if !strings.HasPrefix(fp.RepoPath, "hosts/"+cfg.Host+"/") || path.Clean(fp.RepoPath) != fp.RepoPath {
			return nil, fmt.Errorf("executor: repo_path %q on %q must be a clean path under hosts/%s/", fp.RepoPath, p, cfg.Host)
		}
		if _, err := fp.perm(); err != nil {
			return nil, fmt.Errorf("executor: mode %q on %q: %w", fp.Mode, p, err)
		}
		fp.LocalPath = p
		files[p] = fp
	}

	if cfg.FenceDir == "" {
		cfg.FenceDir = lease.DirFor(cfg.BudgetFile)
	}

	backup := ""
	if cfg.SelfUpdate != nil && cfg.SelfUpdate.Hypervisor != nil {
		backup = cfg.SelfUpdate.Hypervisor.BackupUnit
	}
	return &Server{
		used:     &approvals{path: filepath.Join(cfg.FenceDir, "approvals.json")},
		cfg:      cfg,
		deps:     deps,
		units:    units,
		files:    files,
		scrubber: redact.Default.With(cfg.RedactMarkers...),
		counts:   make(map[metricKey]uint64),
		facts:    hyper.NewSystem(backup),
	}, nil
}

// Mesh is what the executor needs of its connection. *mesh.Client is one.
type Mesh interface {
	PauseChecker
	lease.Store
	PublishRecord(host string, r journal.Record) error
	Connected() bool
	ControlUsable() error
}

// Open sets up the executor of a host with everything that its changes need: the lease of the host, the journal and the
// budget. act is nil except in tests.
func Open(cfg Config, gate *authority.Gate, mesh Mesh, keys envelope.Keys, act UnitActuator) (*Server, error) {
	if cfg.FenceDir == "" {
		cfg.FenceDir = lease.DirFor(cfg.BudgetFile)
	}
	var s *Server
	leases := lease.NewManager(mesh, lease.Config{Owner: cfg.Host, Dir: cfg.FenceDir,
		Settled: func(ctx context.Context, w lease.Work) (string, error) { return s.Settled(ctx, w) }})
	s, err := NewServer(cfg, Deps{Gate: gate, Pause: mesh, Budget: budget.Open(cfg.BudgetFile), Resource: leases.Host(cfg.Host, cfg.Hypervisor), Actuator: act, Keys: keys})
	if err != nil {
		return nil, err
	}
	s.leases, s.mesh = leases, mesh
	return s, nil
}

// Run serves until ctx ends. It closes what a crash has left behind and sends the journal to the mesh.
func (s *Server) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait() // the journal may be writing
	defer cancel()
	if s.deps.Gate.Mode() == authority.Enforce {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				s.reclaim()
				if paused, _, err := s.mesh.IsPaused(ctx, s.cfg.Host); !paused && err == nil {
					s.leases.Reconcile(ctx, "host.")
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.leases.Journal().Run(ctx.Done(), func(r journal.Record) error { return s.mesh.PublishRecord(s.cfg.Host, r) })
	}()
	return s.ListenAndServe(ctx)
}

// oldFile goes into the record of a file change that broke off. It is short, because the dashboard leaves out long details.
const oldFile = "; the unit may still run with the old file"

// Settled checks whether an earlier open work record has settled on the host.
func (s *Server) Settled(ctx context.Context, w lease.Work) (string, error) {
	if w.Op == OpRestartHost {
		return s.settledRestart(w)
	}
	if w.Target == "" || filepath.IsAbs(w.Target) {
		return "file without a unit, replaced in one step", nil
	}
	if unitNameRe.MatchString(w.Target) && s.deps.Actuator != nil {
		state, err := s.deps.Actuator.Settled(ctx, w.Target)
		// The node compares only the file, so nobody else would notice that the restart is missing. "converge" is the
		// name of this operation in the records that a node of an older release has left.
		if err == nil && (w.Op == OpApplyManagedFile || w.Op == "converge") {
			state += oldFile
		}
		return state, err
	}
	return "", fmt.Errorf("cannot verify unsettled target %q", w.Target)
}

// Listen binds a Unix socket for the user and the group of this process, in a directory that nobody else can change.
func Listen(path string) (*net.UnixListener, error) {
	if err := verifySocketDir(path); err != nil {
		return nil, fmt.Errorf("socket directory unsafe: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("existing %q is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Peer tells who is at the other end, as the kernel knows it.
func Peer(conn *net.UnixConn) (PeerCred, error) { return readPeerCred(conn) }

// ListenAndServe binds the Unix domain socket after validating directory ownership/symlinks and serves until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := Listen(s.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("executor: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.cfg.SocketPath)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(uc *net.UnixConn) {
			defer wg.Done()
			s.serveConn(ctx, uc)
		}(conn)
	}
}

func (s *Server) serveConn(ctx context.Context, conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	start := time.Now()
	_ = conn.SetDeadline(start.Add(maxTimeout + answerTime))

	peer, err := readPeerCred(conn)
	if err != nil {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "peer_cred", Detail: "cannot read peer credentials"})
		_, _ = io.Copy(io.Discard, io.LimitReader(conn, 4096))
		return
	}
	if !slices.Contains(s.cfg.AllowedUIDs, peer.UID) {
		log.Printf("executor host=%s denied peer uid=%d pid=%d", s.cfg.Host, peer.UID, peer.PID)
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "peer_uid", Detail: fmt.Sprintf("uid %d not allowed", peer.UID)})
		_, _ = io.Copy(io.Discard, io.LimitReader(conn, 4096))
		return
	}

	raw, err := io.ReadAll(io.LimitReader(conn, MaxRequestBytes+1))
	if err != nil {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "io", Detail: "read failed"})
		return
	}
	if len(raw) == 0 || len(raw) > MaxRequestBytes {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "size", Detail: "request empty or exceeds 64 KiB"})
		return
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "encoding", Detail: "NUL byte or invalid UTF-8"})
		return
	}

	var req Request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "schema", Detail: "invalid request JSON"})
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		s.writeResp(conn, start, "unknown", Response{Status: "denied", Reason: "schema", Detail: "trailing data after JSON object"})
		return
	}

	timeout := defaultTimeout
	if req.DeadlineMS > 0 {
		timeout = min(time.Duration(req.DeadlineMS)*time.Millisecond, maxTimeout)
	}
	if long := map[string]time.Duration{OpUpdatePackages: updateTimeout, OpRestartHost: downTime(s.hypervisor() != nil)}[req.Operation]; long > 0 {
		timeout = long
		_ = conn.SetDeadline(start.Add(long + answerTime))
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp := s.Handle(reqCtx, peer, req)
	s.writeResp(conn, start, catalogOp(req.Operation), resp)
}

func catalogOp(op string) string {
	switch op {
	case OpReadUnitStatus, OpRestartUnit, OpReloadUnit, OpApplyManagedFile, OpUpdatePackages, OpRestartHost, OpCleanEphemeral:
		return op
	default:
		return "unknown"
	}
}

func (s *Server) writeResp(conn *net.UnixConn, start time.Time, op string, resp Response) {
	resp.DurationMS = time.Since(start).Milliseconds()
	resp.Detail = truncate(s.scrubber.Text("executor", resp.Detail), 512)
	s.mu.Lock()
	s.counts[metricKey{op: op, status: resp.Status, reason: resp.Reason}]++
	s.mu.Unlock()
	data, err := json.Marshal(resp)
	if err == nil {
		_, _ = conn.Write(append(data, '\n'))
	}
}

// Handle evaluates and executes a decoded Request for an already UID-verified peer.
func (s *Server) Handle(ctx context.Context, peer PeerCred, req Request) Response {
	deny := func(reason, detail string) Response {
		log.Printf("executor host=%s op=%s uid=%d pid=%d result=denied reason=%s",
			s.cfg.Host, catalogOp(req.Operation), peer.UID, peer.PID, reason)
		return Response{Allowed: false, Status: "denied", Reason: reason, ActionID: req.ActionID, Detail: detail}
	}

	if !slices.Contains(s.cfg.AllowedUIDs, peer.UID) {
		return deny("peer_uid", fmt.Sprintf("uid %d not allowed", peer.UID))
	}
	if req.SchemaVersion != SchemaVersion {
		return deny("schema_version", fmt.Sprintf("unsupported schema_version %d", req.SchemaVersion))
	}
	if !uuidV7Re.MatchString(req.ActionID) || !uuidV7Re.MatchString(req.IncidentID) {
		return deny("id", "action_id and incident_id must be lowercase RFC 9562 UUIDv7")
	}

	switch req.Operation {
	case OpReadUnitStatus:
		return s.handleReadUnit(ctx, req, deny)
	case OpRestartUnit, OpReloadUnit:
		return s.handleUnitMutation(ctx, peer, req, deny)
	case OpApplyManagedFile:
		return s.handleApplyFile(ctx, peer, req, deny)
	case OpUpdatePackages:
		return s.handleUpdate(ctx, peer, req, deny)
	case OpCleanEphemeral:
		return s.handleCleanEphemeral(ctx, peer, req, deny)
	case OpRestartHost:
		return s.handleRestartHost(ctx, peer, req, deny)
	default:
		return deny("unknown_operation", "operation is not in closed catalog")
	}
}

func (s *Server) checkHostResource(resourceID, kind, expectedTarget string) error {
	want := fmt.Sprintf("host:%s/%s:%s", s.cfg.Host, kind, expectedTarget)
	if resourceID != want {
		return fmt.Errorf("resource_id must match %q", want)
	}
	return nil
}

// protectedUnit also covers deny_units.
func (s *Server) protectedUnit(unit string) bool {
	if isProtectedUnit(unit) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(unit))
	for _, p := range s.cfg.DenyUnits {
		if strings.HasPrefix(lower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// protectedPath also covers deny_paths.
func (s *Server) protectedPath(p string) bool {
	if isProtectedPath(p) {
		return true
	}
	clean := strings.ToLower(filepath.Clean(p))
	for _, d := range s.cfg.DenyPaths {
		d = strings.ToLower(filepath.Clean(d))
		if clean == d || strings.HasPrefix(clean, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

func isProtectedUnit(unit string) bool {
	lower := strings.ToLower(strings.TrimSpace(unit))
	for _, p := range deniedUnitPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func isProtectedPath(p string) bool {
	clean := filepath.Clean(p)
	lower := strings.ToLower(clean)
	if strings.HasSuffix(lower, "/vault.yml") || strings.HasSuffix(lower, "/vault.yaml") {
		return true
	}
	withSlash := lower + "/"
	for _, frag := range deniedPathFragments {
		if strings.HasPrefix(lower, frag) || strings.Contains(withSlash, frag) {
			return true
		}
	}
	return false
}

func (s *Server) handleReadUnit(ctx context.Context, req Request, deny func(string, string) Response) Response {
	if s.deps.Gate == nil || s.deps.Gate.Mode() == authority.Disabled {
		return deny("mode", "executor is disabled")
	}
	unit := strings.TrimSpace(req.Params.Unit)
	if !unitNameRe.MatchString(unit) {
		return deny("unit", "invalid unit name")
	}
	if err := s.checkHostResource(req.ResourceID, "unit", unit); err != nil {
		return deny("resource", err.Error())
	}
	if s.protectedUnit(unit) {
		return deny("protected_unit", "protected unit is denied")
	}
	if _, ok := s.units[unit]; !ok {
		return deny("allowlist", "unit is not in allow_units")
	}
	state, err := s.deps.Actuator.Status(ctx, unit)
	if err != nil {
		return Response{Allowed: true, Status: "failed", Reason: "actuator", ActionID: req.ActionID, State: state, Detail: err.Error()}
	}
	return Response{Allowed: true, Status: "ok", ActionID: req.ActionID, State: state}
}

func (s *Server) handleUnitMutation(ctx context.Context, peer PeerCred, req Request, deny func(string, string) Response) Response {
	// 1. Authority ceiling first: passive modes never touch pause, budgets, leases or actuators.
	unit := strings.TrimSpace(req.Params.Unit)
	if s.deps.Gate == nil || !s.deps.Gate.Allow(req.Operation, unit) {
		reason := "mode"
		if s.deps.Gate == nil {
			reason = "uninitialized"
		} else if unit == "" {
			reason = "resource"
		}
		return deny(reason, "authority denied operation")
	}
	if !unitNameRe.MatchString(unit) {
		return deny("unit", "invalid unit name")
	}
	if err := s.checkHostResource(req.ResourceID, "unit", unit); err != nil {
		return deny("resource", err.Error())
	}
	if s.protectedUnit(unit) {
		return deny("protected_unit", "protected unit cannot be mutated by executor")
	}
	pol, ok := s.units[unit]
	if !ok {
		return deny("allowlist", "unit is not in allow_units")
	}
	if req.Operation == OpReloadUnit && !pol.AllowReload {
		return deny("allowlist", "reload is not enabled for unit")
	}

	charges := []budget.Charge{budget.Restart(unit, s.cfg.MaxPerHour, time.Duration(s.cfg.CooldownSec)*time.Second)}
	if req.Params.AfterRepair {
		if req.Operation != OpRestartUnit {
			return deny("params", "after_repair is for restart_unit")
		}
		// It counts for the unit. The caller only claims that there was a session, so this has its own limit.
		charges = []budget.Charge{budget.Restart(unit, 0, 0), {Key: "after-repair/" + unit, Max: maxAfterRepair, Window: time.Hour}}
	}
	return s.executeGated(ctx, peer, req, unit, charges, nil, deny, func(actCtx context.Context) error {
		if req.Operation == OpReloadUnit {
			return s.deps.Actuator.Reload(actCtx, unit)
		}
		return s.deps.Actuator.Restart(actCtx, unit)
	})
}

// handleUpdate installs the updates of the host. The request names nothing: neither packages nor options.
func (s *Server) handleUpdate(ctx context.Context, peer PeerCred, req Request, deny func(string, string) Response) Response {
	if s.deps.Gate == nil || !s.deps.Gate.Allow(OpUpdatePackages, UpdateUnit) {
		return deny("mode", "authority denied operation")
	}
	if err := s.checkHostResource(req.ResourceID, "packages", "all"); err != nil {
		return deny("resource", err.Error())
	}
	if req.Params != (Params{}) {
		return deny("params", "update_packages takes no parameters")
	}
	if s.cfg.SelfUpdate == nil {
		return deny("allowlist", "this host does not update itself")
	}
	if in, err := s.cfg.SelfUpdate.open(time.Now()); err != nil || !in {
		return deny("window", "outside of the maintenance window")
	}
	up, ok := s.deps.Actuator.(Updater)
	if !ok {
		return deny("unsupported", "no updates on this system")
	}
	charges := []budget.Charge{{Key: "update-packages", Max: maxUpdates, Window: 20 * time.Hour}}
	return s.executeGated(ctx, peer, req, UpdateUnit, charges, nil, deny, up.Update)
}

func (s *Server) handleApplyFile(ctx context.Context, peer PeerCred, req Request, deny func(string, string) Response) Response {
	target := strings.TrimSpace(req.Params.LocalPath)
	// 1. Authority ceiling first.
	if s.deps.Gate == nil || !s.deps.Gate.Allow(OpApplyManagedFile, target) {
		reason := "mode"
		if s.deps.Gate == nil {
			reason = "uninitialized"
		} else if target == "" {
			reason = "resource"
		}
		return deny(reason, "authority denied operation")
	}
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return deny("path", "local_path must be clean and absolute")
	}
	if err := s.checkHostResource(req.ResourceID, "file", target); err != nil {
		return deny("resource", err.Error())
	}
	if s.protectedPath(target) {
		return deny("protected_path", "protected T3 path cannot be written by executor")
	}
	fp, ok := s.files[target]
	if !ok {
		return deny("allowlist", "local_path is not in allow_files")
	}
	if fp.RestartUnit != "" && s.protectedUnit(fp.RestartUnit) {
		return deny("protected_unit", "paired restart_unit is protected")
	}

	m := sha256Re.FindStringSubmatch(strings.ToLower(strings.TrimSpace(req.Params.ExpectedSHA256)))
	if len(m) != 2 {
		return deny("digest", "expected_sha256 must be 64 lowercase hex characters")
	}
	content, err := base64.StdEncoding.DecodeString(req.Params.ContentB64)
	if err != nil {
		return deny("content", "content_b64 is not valid base64")
	}
	if len(content) > MaxManagedFileSize {
		return deny("size", "decoded file exceeds 32 KiB limit")
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != m[1] {
		return deny("digest_mismatch", "content digest does not match expected_sha256")
	}

	// The node is not trusted to say what the content should be. A Steward must have signed it for this file.
	approval := req.Params.ApprovalBundle
	if s.cfg.RequirePeerApproval && (approval == nil || approval.Peer == nil) {
		return deny("peer_unsigned", fmt.Sprintf("%s has no peer reviewer approval", fp.RepoPath))
	}
	approved := func() error { return approval.Verify(s.deps.Keys, s.cfg.Host, fp.RepoPath, content, time.Now()) }
	err = approved()
	if err == nil {
		err = s.used.check(target, approval)
	}
	if err != nil {
		return deny(approvalReason(err), err.Error())
	}

	perm, _ := fp.perm() // checked at the start

	journalTarget := target
	if fp.RestartUnit != "" {
		journalTarget = fp.RestartUnit
	}
	charges := []budget.Charge{{
		Key:    "file/" + target,
		Max:    s.cfg.MaxPerHour,
		Window: time.Hour,
		Gap:    time.Duration(s.cfg.CooldownSec) * time.Second,
	}}
	if fp.RestartUnit != "" {
		charges = append(charges, budget.Restart(fp.RestartUnit, 0, 0)) // counted, but the file goes with its restart
	}
	// Waiting for the lease takes time, and another request may have written the file meanwhile.
	use := func() error {
		if err := approved(); err != nil {
			return err
		}
		return s.used.use(target, approval)
	}
	return s.executeGated(ctx, peer, req, journalTarget, charges, use, deny, func(actCtx context.Context) error {
		if err := writeFileNoSymlink(target, content, perm); err != nil {
			return err
		}
		if fp.RestartUnit != "" {
			return s.deps.Actuator.Restart(actCtx, fp.RestartUnit)
		}
		return nil
	})
}

func (s *Server) executeGated(
	ctx context.Context,
	peer PeerCred,
	req Request,
	journalTarget string,
	charges []budget.Charge,
	approve func() error, // nil if the operation needs no approval
	deny func(string, string) Response,
	effect func(context.Context) error,
) Response {
	if s.deps.Pause == nil {
		return deny("pause_unconfigured", "pause switch is not configured")
	}
	if paused, reason, err := s.deps.Pause.IsPaused(ctx, s.cfg.Host); paused || err != nil {
		return deny(DeniedPaused, reason)
	}
	if s.deps.Budget == nil {
		return deny("budget_unconfigured", "budget ledger is not configured")
	}
	if err := s.deps.Budget.Check(charges...); err != nil {
		return deny(DeniedBudget, err.Error())
	}
	if s.deps.Resource == nil {
		return deny("lease_unconfigured", "lease resource is not configured")
	}

	purpose := fmt.Sprintf("execd uid=%d incident=%s action=%s op=%s", peer.UID, req.IncidentID, req.ActionID, req.Operation)
	if a := req.Params.ApprovalBundle; a != nil {
		// The target in the records is the unit, so this is where they name the file.
		purpose += fmt.Sprintf(" file=%s approved_by=%s commit=%s", strings.TrimSpace(req.Params.LocalPath), a.From, a.Commit)
	}
	resource := s.deps.Resource
	if req.Operation == OpRestartHost {
		resource = s.leases.Down(s.cfg.Host, s.cfg.Hypervisor, s.cfg.SelfUpdate.Group)
		if s.hypervisor() != nil {
			resource = s.withGuests(resource)
		}
	}
	l, err := resource.Acquire(ctx, purpose)
	if err != nil {
		return deny(leaseReason(err), err.Error())
	}
	goesDown := false
	defer func() {
		if goesDown {
			l.Abandon()
		} else {
			l.Release()
		}
	}()

	work := l.Context()
	if req.Operation == OpUpdatePackages || req.Operation == OpRestartHost {
		work = ctx // it cannot be broken off when the lease is lost, and an update may cut the network for a moment
	}
	var gateReason string
	started := false
	err = l.Act(work, req.Operation, journalTarget, func(actCtx context.Context) error {
		if !s.deps.Gate.Allow(req.Operation, journalTarget) {
			gateReason = "mode"
			return errors.New("authority denied operation")
		}
		if paused, reason, perr := s.deps.Pause.IsPaused(actCtx, s.cfg.Host); paused || perr != nil {
			gateReason = DeniedPaused
			return fmt.Errorf("paused: %s", reason)
		}
		if approve != nil {
			if aerr := approve(); aerr != nil {
				gateReason = approvalReason(aerr)
				return aerr
			}
		}
		if berr := s.deps.Budget.Spend(charges...); berr != nil {
			gateReason = DeniedBudget
			return berr
		}
		return nil
	}, func(ctx context.Context) error { started = true; return effect(ctx) })
	goesDown = started && req.Operation == OpRestartHost && ctx.Err() != nil
	if err != nil {
		if gateReason != "" {
			return deny(gateReason, approvalDetail(err))
		}
		if !started {
			return deny(leaseReason(err), err.Error())
		}
		return Response{Allowed: true, Status: "failed", Reason: "effect", ActionID: req.ActionID, Detail: err.Error()}
	}
	return Response{Allowed: true, Status: "ok", ActionID: req.ActionID}
}

func leaseReason(err error) string {
	if errors.Is(err, lease.ErrUnsettled) {
		return DeniedUnsettled
	}
	return DeniedLease
}

// Metrics renders Prometheus textfile metrics for executor requests and denials.
func (s *Server) Metrics() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	var lines []string
	for k, n := range s.counts {
		lines = append(lines, fmt.Sprintf("rhizod_execd_requests_total{operation=%q,status=%q,reason=%q} %d\n", k.op, k.status, k.reason, n))
	}
	s.mu.Unlock()
	sort.Strings(lines)
	var b strings.Builder
	if s.deps.Gate != nil {
		b.WriteString(s.deps.Gate.Metrics())
	}
	if s.deps.Budget != nil {
		b.WriteString(s.deps.Budget.Metrics(s.deps.Gate.Role()))
	}
	if s.scrubber != nil {
		b.WriteString(s.scrubber.Metrics(s.deps.Gate.Role()))
	}
	if s.leases != nil {
		b.WriteString(s.leases.Metrics(s.deps.Gate.Role(), "host."))
	}
	connected := 0
	if s.mesh != nil {
		if s.mesh.Connected() {
			connected = 1
		}
		b.WriteString(mesh.ControlMetrics(s.deps.Gate.Role(), s.mesh.ControlUsable()))
	}
	fmt.Fprintf(&b, "# HELP rhizod_execd_nats_connected 1 when the executor is connected to the mesh. Without it, it refuses every change.\n# TYPE rhizod_execd_nats_connected gauge\nrhizod_execd_nats_connected %d\n", connected)
	b.WriteString(strings.Join(lines, ""))
	return b.String()
}

// Client sends typed requests to a local `rhizod execd` Unix socket.
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

// NewClient constructs a local IPC Client for socketPath.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = defaultSocketPath
	}
	return &Client{SocketPath: socketPath, Timeout: defaultTimeout}
}

// Call executes one typed Request against `rhizod execd`.
func (c *Client) Call(ctx context.Context, req Request) (Response, error) {
	var resp Response
	if req.SchemaVersion == 0 {
		req.SchemaVersion = SchemaVersion
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return resp, err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if _, err := conn.Write(payload); err != nil {
		return resp, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	raw, err := io.ReadAll(io.LimitReader(conn, MaxRequestBytes))
	if err != nil {
		return resp, err
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return resp, fmt.Errorf("executor client decode: %w", err)
	}
	return resp, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
