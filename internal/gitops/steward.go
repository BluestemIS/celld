package gitops

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/guard"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/nats-io/nats.go"
)

// StewardConfig configures the deterministic Policy Gate & Git Steward daemon.
type StewardConfig struct {
	Host            string      `yaml:"host"`
	NATS            mesh.Config `yaml:"nats"`
	Opik            opik.Config   `yaml:"opik,omitempty"`
	Memory          memory.Config `yaml:"memory,omitempty"`
	Earned          EarnedPolicy  `yaml:"earned,omitempty"`
	KeyFile         string        `yaml:"key_file"`
	TrustedKeysFile string      `yaml:"trusted_keys_file"`
	RepoDir         string      `yaml:"repo_dir"`
	SeenFile        string      `yaml:"seen_file"` // messages already used
	MetricsFile     string      `yaml:"metrics_file,omitempty"`

	// How many proposals of one host go to review. A node with honest intentions needs less, see quickRefusals there.
	MaxPerHour int    `yaml:"max_proposals_per_hour,omitempty"` // default 10
	MaxPerDay  int    `yaml:"max_proposals_per_day,omitempty"`  // default 30
	BudgetFile string `yaml:"budget_file,omitempty"`            // default proposals.json beside seen_file
}

// MaxPendingAge is how long the Steward waits for a verdict.
const MaxPendingAge = 15 * time.Minute

type pendingReview struct {
	req ReviewRequest
	at  time.Time
}

// peerPair is what a reviewer has signed for the last change of a file: its content, and the one from before.
type peerPair struct {
	Approval envelope.PeerApproval `json:"approval"`
	Undo     envelope.PeerApproval `json:"undo"`
}

// Steward verifies proposals, enforces host-scope + T3 rules, dispatches cross-HV reviews,
// and commits approved changes with cryptographic trailers.
type Steward struct {
	gate  *authority.Gate
	cfg   StewardConfig
	nc    *mesh.Client
	oc    *opik.Client
	priv  ed25519.PrivateKey
	trust *TrustStore
	sign  *envelope.Signer
	guard *envelope.Guard
	files  *Setup // nil without metrics
	limit  *budget.Ledger
	earned *EarnedTracker

	mu            sync.Mutex
	pending       map[string]pendingReview
	done          map[string]bool
	peerApprovals map[string]map[string]peerPair // host -> repoPath -> last change
	recentMerged  map[string][]string            // incidentID -> merged files (for durability attribution)

	repo sync.Mutex // for changes of the repository
}

// NewSteward loads keys/trust store and initializes a Steward.
func NewSteward(cfg StewardConfig, nc *mesh.Client, oc *opik.Client) (*Steward, error) {
	if cfg.SeenFile == "" {
		cfg.SeenFile = "/var/lib/rhizod/seen-steward.log"
	}
	var files *Setup
	if cfg.MetricsFile != "" {
		repo := Part{PartRepo, func() error { return checkRepo(cfg.RepoDir) }}
		files = NewSetup(append(Files(cfg.KeyFile, cfg.TrustedKeysFile, cfg.SeenFile), repo)...)
	}
	if nc.Gate().Mode() != authority.Enforce {
		return &Steward{cfg: cfg, nc: nc, gate: nc.Gate(), oc: oc, files: files}, nil
	}
	priv, err := LoadPrivateKey(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load steward key: %w", err)
	}
	trust, err := LoadTrustStore(cfg.TrustedKeysFile)
	if err != nil {
		return nil, fmt.Errorf("load trust store: %w", err)
	}
	guard, err := envelope.NewGuard("steward", cfg.SeenFile, trust)
	if err != nil {
		return nil, fmt.Errorf("used messages: %w", err)
	}
	if cfg.MaxPerHour <= 0 {
		cfg.MaxPerHour = 10
	}
	if cfg.MaxPerDay <= 0 {
		cfg.MaxPerDay = 30
	}
	if cfg.BudgetFile == "" {
		cfg.BudgetFile = filepath.Join(filepath.Dir(cfg.SeenFile), "proposals.json")
	}
	earned := NewEarnedTracker(cfg.Earned, cfg.RepoDir)
	if err := earned.SetStateFile(filepath.Join(filepath.Dir(cfg.SeenFile), "earned_streaks.json")); err != nil {
		log.Printf("rhizod steward: earned streaks not loaded: %v", err)
	}
	st := &Steward{
		limit:         budget.Open(cfg.BudgetFile),
		earned:        earned,
		sign:          envelope.NewSigner(cfg.Host, envelope.Steward, priv),
		guard:         guard,
		files:         files,
		gate:          nc.Gate(),
		cfg:           cfg,
		nc:            nc,
		oc:            oc,
		priv:          priv,
		trust:         trust,
		pending:       make(map[string]pendingReview),
		done:          make(map[string]bool),
		peerApprovals: make(map[string]map[string]peerPair),
		recentMerged:  make(map[string][]string),
	}
	st.loadPeerApprovals()
	return st, nil
}

func (s *Steward) peerApprovalsPath() string {
	return filepath.Join(filepath.Dir(s.cfg.SeenFile), "peer_approvals.json")
}

// loadPeerApprovals leaves out what an older release wrote: those are over, and name no commit.
func (s *Steward) loadPeerApprovals() {
	path := s.peerApprovalsPath()
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rhizod steward: read %s: %v", path, err)
		}
		return
	}
	var loaded map[string]map[string]peerPair
	if err := json.Unmarshal(b, &loaded); err != nil {
		log.Printf("rhizod steward: parse %s: %v", path, err)
		return
	}
	s.peerApprovals = current(loaded)
}

// current copies the pairs that still count.
func current(all map[string]map[string]peerPair) map[string]map[string]peerPair {
	from := time.Now().Add(-envelope.PeerApprovalTTL).UnixMilli()
	out := make(map[string]map[string]peerPair, len(all))
	for host, byPath := range all {
		for rel, pair := range byPath {
			if pair.Approval.Issued <= from {
				continue
			}
			if out[host] == nil {
				out[host] = make(map[string]peerPair)
			}
			out[host][rel] = pair
		}
	}
	return out
}

// keepPeerApprovals writes down the co-signatures of a change. It has to be done before the commit: the content from
// before is among them, so they are right with and without it. Without them the host would refuse the change for good.
func (s *Steward) keepPeerApprovals(host string, pairs map[string]peerPair) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := current(s.peerApprovals)
	if next[host] == nil {
		next[host] = make(map[string]peerPair)
	}
	for rel, pair := range pairs {
		next[host][rel] = pair
	}
	b, err := json.Marshal(next)
	if err == nil {
		err = durable.Replace(s.peerApprovalsPath(), b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("keep the co-signatures: %w", err)
	}
	s.peerApprovals = next
	return nil
}

// peerApproval gives the co-signature for the content that is in the repository now.
func (s *Steward) peerApproval(host, rel, sha string) *envelope.PeerApproval {
	s.mu.Lock()
	defer s.mu.Unlock()
	pair := s.peerApprovals[host][rel]
	for _, pa := range []envelope.PeerApproval{pair.Approval, pair.Undo} {
		if pa.SHA256 == sha {
			return &pa
		}
	}
	return nil
}

// Guard gives the metrics of refused messages.
func (s *Steward) Guard() *envelope.Guard { return s.guard }

// Metrics is for one caller at a time.
func (s *Steward) Metrics() string {
	return "# HELP rhizod_steward_up Always 1 when the Steward is running.\n# TYPE rhizod_steward_up gauge\nrhizod_steward_up 1\n" +
		roleMetrics(s.nc, s.files, s.guard)
}

// roleMetrics is what the Steward and the reviewer report in the same way.
func roleMetrics(nc *mesh.Client, files *Setup, guard *envelope.Guard) string {
	role, connected := nc.Gate().Role(), 0
	if nc.Connected() {
		connected = 1
	}
	return fmt.Sprintf("# HELP rhizod_%[1]s_nats_connected 1 when connected to the mesh.\n# TYPE rhizod_%[1]s_nats_connected gauge\nrhizod_%[1]s_nats_connected %[2]d\n", role, connected) +
		nc.Gate().Metrics() + mesh.ControlMetrics(role, nc.ControlUsable()) + files.Metrics(role, time.Now()) +
		envelope.Metrics(guard) + redact.Default.Metrics(role)
}

// Run subscribes to proposal submissions and peer verdicts until ctx is cancelled.
func (s *Steward) Run(ctx context.Context) error {
	if s.gate.Mode() != authority.Enforce {
		<-ctx.Done()
		return nil
	}

	sub1, err := s.nc.SubscribeAll("mesh.proposals.*.submit", func(m *nats.Msg) {
		if envelope.Claims(envelope.Undo, m) {
			u, from, err := envelope.Receive[Undo](s.guard, envelope.Undo, m)
			if err == nil && u.Host != from {
				err = fmt.Errorf("%s wants to undo a change of %q", from, u.Host)
			}
			if err != nil {
				log.Printf("rhizod steward: %v", err)
				return
			}
			s.HandleUndo(ctx, u)
			return
		}
		p, from, err := envelope.Receive[Proposal](s.guard, envelope.Proposal, m)
		if err == nil && p.Host != from {
			err = fmt.Errorf("%s sent a proposal of %q", from, p.Host)
		}
		if err != nil {
			log.Printf("rhizod steward: %v", err)
			return
		}
		s.HandleProposal(ctx, p)
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub1.Unsubscribe() }()
	defer s.guard.Close()

	sub2, err := s.nc.SubscribeAll("mesh.proposals.*.verdict", func(m *nats.Msg) {
		v, from, err := envelope.Receive[PeerVerdict](s.guard, envelope.Verdict, m)
		if err == nil && v.ReviewerHost != from {
			err = fmt.Errorf("%s sent a verdict of %q", from, v.ReviewerHost)
		}
		if err != nil {
			log.Printf("rhizod steward: %v", err)
			return
		}
		s.HandleVerdict(ctx, v)
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub2.Unsubscribe() }()

	if subAudit, aerr := s.nc.SubscribeAll("mesh.audit.>", func(m *nats.Msg) {
		var ev protocol.AuditEvent
		if json.Unmarshal(m.Data, &ev) != nil || ev.IncidentID == "" {
			return
		}
		s.handleEarnedAudit(ev)
	}); aerr == nil {
		defer func() { _ = subAudit.Unsubscribe() }()
	}

	sub3, err := s.nc.SubscribeAll("mesh.proposals.*.pull", func(m *nats.Msg) {
		pr, host, err := envelope.Receive[PullRequest](s.guard, envelope.Pull, m)
		if err != nil {
			log.Printf("rhizod steward: %v", err)
			return
		}
		if pr.Host != "" && pr.Host != host {
			return
		}
		// Answer only the host that asked. The Steward must not publish to any subject a request names.
		id, ok := strings.CutPrefix(pr.Reply, protocol.PullReplyPrefix(host))
		if !ok || id == "" || id != protocol.SanitizeToken(id) {
			log.Printf("rhizod steward: pull from %s rejected: invalid reply subject", host)
			return
		}
		st, err := s.BuildHostState(host)
		if err != nil {
			log.Printf("rhizod steward: BuildHostState(%s) failed: %v", host, err)
			return
		}
		if err := s.sign.Publish(s.nc.Conn(), envelope.State, pr.Reply, st); err != nil {
			log.Printf("rhizod steward: state for %s not sent: %v", host, err)
		}
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub3.Unsubscribe() }()

	log.Printf("rhizod steward running host=%s repo=%s trusted=%d", s.cfg.Host, s.cfg.RepoDir, len(s.trust.Hosts))
	<-ctx.Done()
	return nil
}

const maxHostStateFileBytes = 256 * 1024

// BuildHostState reads the files under hosts/<host>/ for Pull-GitOps convergence and approves each one.
// It reads them from the commit at HEAD and not from the working tree, where a change can lie that was
// never committed: an approval must be true for the commit it names.
func (s *Steward) BuildHostState(host string) (HostState, error) {
	if !s.gate.Allow("state", host) {
		return HostState{}, fmt.Errorf("authority denied state")
	}

	if host == "" || strings.Contains(host, "/") || strings.Contains(host, "..") {
		return HostState{}, fmt.Errorf("invalid host %q", host)
	}
	commit, err := s.git("rev-parse", "HEAD")
	if err != nil {
		return HostState{}, err
	}
	commit = strings.TrimSpace(commit)
	short, err := s.git("rev-parse", "--short", commit)
	if err != nil {
		return HostState{}, err
	}
	tree, err := s.git("ls-tree", "-r", "-l", "-z", commit, "--", fmt.Sprintf("hosts/%s/", host))
	if err != nil {
		return HostState{}, err
	}

	st := HostState{
		Host:      host,
		CommitSHA: strings.TrimSpace(short),
		Files:     make(map[string]string),
		Approvals: make(map[string]envelope.FileApproval),
		GateHost:  s.cfg.Host,
	}
	for _, entry := range strings.Split(strings.TrimSuffix(tree, "\x00"), "\x00") {
		// mode, type, object and size, then a tab and the path
		info, rel, _ := strings.Cut(entry, "\t")
		f := strings.Fields(info)
		if len(f) != 4 || !strings.HasPrefix(f[0], "100") { // no symlinks and no submodules
			continue
		}
		if size, err := strconv.Atoi(f[3]); err != nil || size > maxHostStateFileBytes {
			continue
		}
		if why := guard.CheckPath(filepath.Join(s.cfg.RepoDir, rel), s.cfg.RepoDir, s.cfg.RepoDir, true); why != "" {
			continue
		}
		content, err := s.git("cat-file", "blob", f[2])
		if err != nil {
			return HostState{}, err
		}
		approval, err := s.sign.ApproveFile(host, rel, commit, []byte(content))
		if err != nil {
			return HostState{}, fmt.Errorf("approve %s: %w", rel, err)
		}
		approval.Peer = s.peerApproval(host, rel, approval.SHA256)
		st.Files[rel], st.Approvals[rel] = content, approval
	}
	st.Timestamp = time.Now().UTC()
	return st, nil
}

func (s *Steward) git(args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"-C", s.cfg.RepoDir}, args...)...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return string(out), nil
}

// HandleProposal deterministically validates signature, scope, T3 rules, and git apply --check.
func (s *Steward) HandleProposal(ctx context.Context, p Proposal) {
	if !s.gate.Allow("review_request", p.Host) {
		return
	}

	if err := s.nc.MayAct(ctx, "review_request", p.Host, s.cfg.Host, p.Host); err != nil {
		s.audit("proposal_paused", p.IncidentID, p.Host, "rejected", fmt.Sprintf("proposal=%s %v", p.ProposalID, err))
		return
	}

	start := time.Now().UTC()
	if err := s.validateProposal(p); err != nil {
		s.reject(ctx, p, start, err.Error(), "proposal_rejected")
		return
	}
	if s.earned != nil {
		if ok, why := s.earned.CanAutoApply(p.Files); ok {
			s.audit("earned_shadow", p.IncidentID, p.Host, "eligible", fmt.Sprintf("proposal=%s", p.ProposalID))
		} else {
			s.audit("earned_shadow", p.IncidentID, p.Host, "ineligible", fmt.Sprintf("proposal=%s reason=%s", p.ProposalID, why))
		}
	}
	req, err := s.reviewRequest(p)
	if err == nil {
		err = s.limit.Spend(budget.Charge{Key: "hour/" + p.Host, Max: s.cfg.MaxPerHour, Window: time.Hour},
			budget.Charge{Key: "day/" + p.Host, Max: s.cfg.MaxPerDay, Window: 24 * time.Hour})
	}
	if err != nil {
		s.reject(ctx, p, start, err.Error(), "proposal_rejected")
		return
	}

	s.mu.Lock()
	for id, old := range s.pending {
		if time.Since(old.at) > MaxPendingAge {
			delete(s.pending, id)
			s.done[id] = true
		}
	}
	_, waiting := s.pending[p.ProposalID]
	used := waiting || s.done[p.ProposalID]
	if !used {
		s.pending[p.ProposalID] = pendingReview{req, time.Now()}
	}
	s.mu.Unlock()
	if used {
		// Not s.reject: the result would look like the outcome of the first proposal.
		s.audit("proposal_id_reused", p.IncidentID, p.Host, "rejected", "proposal="+p.ProposalID)
		return
	}

	end := time.Now().UTC()
	s.audit("proposal_gated", p.IncidentID, p.Host, "ok", fmt.Sprintf("proposal=%s files=%v", p.ProposalID, p.Files))
	if s.oc != nil {
		s.oc.CreateSpan(ctx, opik.Span{
			TraceID:   p.IncidentID,
			Name:      "steward:policy_gate",
			Type:      "general",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"proposal_id": p.ProposalID, "host": p.Host, "files": p.Files},
			Output:    map[string]any{"decision": "dispatch_peer_review"},
		})
	}
	if err := s.sign.Publish(s.nc.Conn(), envelope.Review, ReviewSubject(p.ProposalID), req); err != nil {
		s.mu.Lock()
		delete(s.pending, p.ProposalID)
		s.done[p.ProposalID] = true
		s.mu.Unlock()
		s.reject(ctx, p, start, "the review could not be requested: "+err.Error(), "proposal_rejected")
	}
}

func (s *Steward) validateProposal(p Proposal) error {
	if p.ProposalID == "" || p.IncidentID == "" || p.Host == "" {
		return fmt.Errorf("missing proposal_id, incident_id, or host")
	}
	th, ok := s.trust.VerifyHost(p.Host, envelope.Node, p.CanonicalBytes(), p.ProposerSig)
	if !ok {
		return fmt.Errorf("invalid proposer Ed25519 signature for %q", p.Host)
	}
	// The sender checks this too. An older one does not.
	if err := redact.Default.Check("review", p); err != nil {
		return err
	}
	if p.Hypervisor != th.Hypervisor {
		return fmt.Errorf("hypervisor mismatch for %q: got %q want %q", p.Host, p.Hypervisor, th.Hypervisor)
	}
	diffFiles, err := s.touched(p.Diff)
	if err != nil {
		return err
	}
	allowedPrefix := fmt.Sprintf("hosts/%s/", p.Host)
	declared := make(map[string]bool, len(p.Files))
	for _, f := range p.Files {
		declared[filepath.ToSlash(filepath.Clean(f))] = true
	}
	for _, f := range diffFiles {
		if !declared[f] {
			return fmt.Errorf("diff touches undeclared file %q", f)
		}
		if why := guard.CheckPath(filepath.Join(s.cfg.RepoDir, f), s.cfg.RepoDir, s.cfg.RepoDir, true); why != "" {
			return fmt.Errorf("policy guard rejected %q: %s", f, why)
		}
		if !strings.HasPrefix(f, allowedPrefix) {
			return fmt.Errorf("scope violation: %s may only edit %s*, got %q", p.Host, allowedPrefix, f)
		}
	}
	if err := s.checkBaseCommit(p.BaseCommit); err != nil {
		return err
	}
	cmd := s.apply("--check")
	cmd.Stdin = strings.NewReader(p.Diff)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git apply --check failed: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// apply is git apply for a diff on its input. Settings of Git must not change what comes out.
func (s *Steward) apply(args ...string) *exec.Cmd {
	return exec.Command("git", append(append([]string{"-C", s.cfg.RepoDir, "apply", "--whitespace=nowarn"}, args...), "-")...)
}

// touched gives the files that a diff changes, if Git reads the same names in it as we do.
func (s *Steward) touched(diff string) ([]string, error) {
	files, err := ParseDiffFiles(diff)
	if err != nil {
		return nil, err
	}
	cmd := s.apply("--numstat", "-z")
	cmd.Stdin = strings.NewReader(diff)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cannot read the diff: %w", err)
	}
	var git []string
	for _, entry := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		f := strings.SplitN(entry, "\t", 3) // added, removed, path
		git = append(git, f[len(f)-1])
	}
	slices.Sort(git)
	if !slices.Equal(files, git) {
		return nil, fmt.Errorf("the diff can be read in two ways: %q or %q", files, git)
	}
	return files, nil
}

// reviewRequest makes the request for a proposal against HEAD, signed. The reviewer works out the result by itself, and here
// it must be what Git makes of it.
func (s *Steward) reviewRequest(p Proposal) (ReviewRequest, error) {
	s.repo.Lock()
	defer s.repo.Unlock()
	head, err := s.git("rev-parse", "HEAD")
	if err != nil {
		return ReviewRequest{}, err
	}
	req := ReviewRequest{Proposal: p, GateHost: s.cfg.Host, BaseCommit: strings.TrimSpace(head), Base: map[string]string{}}
	files, err := ParseDiffFiles(p.Diff)
	if err != nil {
		return ReviewRequest{}, err
	}
	for _, rel := range files {
		if req.Base[rel], err = s.fileAt(req.BaseCommit, rel); err != nil {
			return ReviewRequest{}, err
		}
	}
	changes, err := req.changes(time.Now())
	if err != nil {
		return ReviewRequest{}, err
	}
	if err := redact.Default.Check("review", req.Base); err != nil {
		return ReviewRequest{}, fmt.Errorf("a file with a secret needs a person: %w", err)
	}
	preview, err := s.preview(req.BaseCommit, p.Diff, files)
	if err != nil {
		return ReviewRequest{}, err
	}
	for _, c := range changes {
		if preview[c.path] != c.after {
			return ReviewRequest{}, fmt.Errorf("git makes something else of the diff for %s", c.path)
		}
	}
	req.GateSig = SignCanonical(s.priv, req.CanonicalBytes())
	return req, nil
}

// fileAt gives the content of a file at a commit. A new file is a matter for a person: nobody could take it back.
func (s *Steward) fileAt(commit, rel string) (string, error) {
	entry, err := s.git("ls-tree", "-z", commit, "--", rel)
	if err != nil {
		return "", err
	}
	info, name, _ := strings.Cut(strings.TrimSuffix(entry, "\x00"), "\t")
	f := strings.Fields(info) // mode, type and object
	if name != rel || len(f) != 3 || !strings.HasPrefix(f[0], "100") {
		return "", fmt.Errorf("%s is no regular file of the repository", rel)
	}
	content, err := s.git("cat-file", "blob", f[2])
	if err == nil && !utf8.ValidString(content) {
		err = fmt.Errorf("%s is no text", rel)
	}
	return content, err
}

// preview gives what Git makes of files with the diff. It uses an index of its own and changes neither the working tree nor
// HEAD. The caller holds repo.
func (s *Steward) preview(commit, diff string, files []string) (map[string]string, error) {
	dir, err := os.MkdirTemp("", "rhizod-preview-*")
	if err != nil {
		return nil, fmt.Errorf("temp dir for diff preview: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	apply := s.apply("--cached")
	apply.Stdin = strings.NewReader(diff)
	for _, cmd := range []*exec.Cmd{exec.Command("git", "-C", s.cfg.RepoDir, "read-tree", commit), apply} {
		cmd.Env = append(os.Environ(), "GIT_INDEX_FILE="+filepath.Join(dir, "index"))
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("preview of the diff: %s (%v)", strings.TrimSpace(string(out)), err)
		}
	}
	after := make(map[string]string, len(files))
	for _, rel := range files {
		ls := exec.Command("git", "-C", s.cfg.RepoDir, "ls-files", "-s", "-z", "--", rel)
		ls.Env = append(os.Environ(), "GIT_INDEX_FILE="+filepath.Join(dir, "index"))
		out, err := ls.Output()
		if err != nil {
			return nil, fmt.Errorf("git ls-files %s: %w", rel, err)
		}
		f := strings.Fields(string(out)) // mode, object, stage and path
		if len(f) < 4 {
			return nil, fmt.Errorf("%s is gone with the diff", rel)
		}
		if after[rel], err = s.git("cat-file", "blob", f[1]); err != nil {
			return nil, err
		}
	}
	return after, nil
}

// checkBaseCommit rejects proposals built against a stale HEAD commit (T02 / ADR-009). A node does not know the commit and
// may leave it out. For the commit it is the one that the review was made against, see applyAndCommit.
func (s *Steward) checkBaseCommit(base string) error {
	base = strings.TrimSpace(base)
	if base == "" {
		return nil
	}
	headOut, err := s.git("rev-parse", "HEAD")
	if err != nil {
		return err
	}
	head := strings.TrimSpace(headOut)
	if head == base || (len(base) >= 7 && strings.HasPrefix(head, base)) {
		return nil
	}
	return fmt.Errorf("stale base_commit %q (HEAD is %s)", base, head)
}

// HandleVerdict verifies peer signature and cross-hypervisor independence before committing.
func (s *Steward) HandleVerdict(ctx context.Context, v PeerVerdict) {
	if !s.gate.Allow("commit", s.cfg.Host) {
		return
	}

	s.mu.Lock()
	if s.done[v.ProposalID] {
		s.mu.Unlock()
		return
	}
	wait, ok := s.pending[v.ProposalID]
	s.mu.Unlock()
	if !ok {
		return
	}
	p := wait.req.Proposal
	if time.Since(wait.at) > MaxPendingAge {
		s.audit("verdict_too_late", p.IncidentID, v.ReviewerHost, "rejected", "proposal="+v.ProposalID)
		return
	}
	if v.ProposalDigest != p.Digest() {
		s.audit("verdict_other_content", p.IncidentID, v.ReviewerHost, "rejected", "proposal="+v.ProposalID)
		return
	}
	th, valid := s.trust.VerifyHost(v.ReviewerHost, envelope.Reviewer, v.CanonicalBytes(), v.PeerSig)
	if !valid {
		s.audit("verdict_invalid_sig", p.IncidentID, v.ReviewerHost, "rejected", fmt.Sprintf("proposal=%s", v.ProposalID))
		return
	}
	if v.ReviewerHypervisor != th.Hypervisor {
		s.audit("verdict_hv_mismatch", p.IncidentID, v.ReviewerHost, "rejected", fmt.Sprintf("proposal=%s", v.ProposalID))
		return
	}
	if v.ReviewerHost == p.Host || v.ReviewerHypervisor == p.Hypervisor {
		s.audit("verdict_same_hv_rejected", p.IncidentID, v.ReviewerHost, "rejected",
			fmt.Sprintf("proposal=%s proposer_hv=%s reviewer_hv=%s", v.ProposalID, p.Hypervisor, v.ReviewerHypervisor))
		return
	}

	s.mu.Lock()
	if s.done[v.ProposalID] {
		s.mu.Unlock()
		return
	}
	s.done[v.ProposalID] = true
	delete(s.pending, v.ProposalID)
	s.mu.Unlock()

	start := time.Now().UTC()
	if v.Decision != "APPROVE" {
		if s.earned != nil {
			s.earned.RecordOutcomeWithReason(p.Files, false, "review_rejected")
			s.audit("earned_demoted", p.IncidentID, p.Host, "reset", "reason=review_rejected")
		}
		res := ProposalResult{
			ProposalID:   p.ProposalID,
			IncidentID:   p.IncidentID,
			Host:         p.Host,
			Status:       "peer_rejected",
			Reason:       v.Critique,
			PeerReviewer: fmt.Sprintf("%s (%s)", v.ReviewerHost, v.ReviewerHypervisor),
			Timestamp:    start,
		}
		s.publishResult(res)
		s.audit("proposal_peer_rejected", p.IncidentID, p.Host, "rejected", v.Critique)
		if s.oc != nil {
			end := time.Now().UTC()
			s.oc.CreateSpan(ctx, opik.Span{
				TraceID:   p.IncidentID,
				Name:      "steward:git_merge",
				Type:      "guardrail",
				StartTime: start,
				EndTime:   &end,
				Output:    map[string]any{"status": "peer_rejected", "critique": v.Critique},
			})
		}
		return
	}

	sha, err := s.applyAndCommit(ctx, wait.req, v)
	end := time.Now().UTC()
	if err != nil {
		s.audit("git_merge_failed", p.IncidentID, p.Host, "error", err.Error())
		s.publishResult(ProposalResult{ProposalID: p.ProposalID, IncidentID: p.IncidentID, Host: p.Host, Status: "failed",
			Reason: "the change was approved, but the Steward could not commit it: " + err.Error(), Timestamp: end})
		return
	}
	res := ProposalResult{
		ProposalID:   p.ProposalID,
		IncidentID:   p.IncidentID,
		Host:         p.Host,
		Status:       "merged",
		CommitSHA:    sha,
		Files:        p.Files,
		PeerReviewer: fmt.Sprintf("%s (%s)", v.ReviewerHost, v.ReviewerHypervisor),
		Timestamp:    end,
	}
	s.publishResult(res)
	s.mu.Lock()
	if s.recentMerged == nil {
		s.recentMerged = make(map[string][]string)
	}
	if len(s.recentMerged) >= 200 {
		clear(s.recentMerged)
	}
	s.recentMerged[p.IncidentID] = slices.Clone(p.Files)
	s.mu.Unlock()
	s.pushState(p.Host)
	s.audit("proposal_merged", p.IncidentID, p.Host, "ok",
		fmt.Sprintf("proposal=%s sha=%s peer=%s", p.ProposalID, sha, res.PeerReviewer))
	if s.oc != nil {
		s.oc.CreateSpan(ctx, opik.Span{
			TraceID:   p.IncidentID,
			Name:      "steward:git_merge",
			Type:      "general",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"proposal_id": p.ProposalID, "files": p.Files},
			Output:    map[string]any{"status": "merged", "commit_sha": sha, "peer_reviewer": res.PeerReviewer},
		})
	}
}

// handleEarnedAudit updates Steward's persistent EarnedTracker when durability holds or relapses.
func (s *Steward) handleEarnedAudit(ev protocol.AuditEvent) {
	if s.earned == nil || ev.IncidentID == "" {
		return
	}
	if ev.Event != "antibody_verified" && ev.Event != "antibody_relapsed" {
		return
	}
	s.mu.Lock()
	files := slices.Clone(s.recentMerged[ev.IncidentID])
	if len(files) > 0 {
		delete(s.recentMerged, ev.IncidentID)
	}
	s.mu.Unlock()
	if len(files) == 0 {
		return
	}
	if ev.Event == "antibody_verified" {
		s.earned.RecordOutcomeWithReason(files, true, "")
		return
	}
	s.earned.RecordOutcomeWithReason(files, false, "antibody_relapsed")
	s.audit("earned_demoted", ev.IncidentID, ev.Host, "reset", "reason=antibody_relapsed")
}

func (s *Steward) pushState(host string) {
	st, err := s.BuildHostState(host)
	if err == nil {
		err = s.sign.Publish(s.nc.Conn(), envelope.State, StateSubject(host), st)
	}
	if err != nil {
		log.Printf("rhizod steward: state for %s not sent: %v", host, err)
	}
}

// HandleUndo puts back what was there before a merged proposal. No reviewer is asked, because nothing new comes in.
// The caller has checked that u comes from its host.
func (s *Steward) HandleUndo(ctx context.Context, u Undo) {
	if !s.gate.Allow("commit", u.Host) {
		return
	}
	sha, files, err := s.undo(ctx, u)
	res := ProposalResult{ProposalID: u.ProposalID, IncidentID: u.IncidentID, Host: u.Host, Status: "undone",
		Reason: "the change did not help", CommitSHA: sha, Files: files, Timestamp: time.Now().UTC()}
	if err != nil {
		res.Status, res.Reason = "undo_failed", err.Error()
		s.audit("proposal_undo_failed", u.IncidentID, u.Host, "error", fmt.Sprintf("proposal=%s %v", u.ProposalID, err))
	} else {
		if s.earned != nil {
			s.earned.RecordOutcomeWithReason(files, false, "undo")
			s.audit("earned_demoted", u.IncidentID, u.Host, "reset", "reason=undo")
		}
		if missing := s.unsigned(u.Host, files); len(missing) > 0 {
			res.Reason += fmt.Sprintf("; no reviewer has signed the content from before of %s, so the host may refuse it", strings.Join(missing, ", "))
		}
		s.audit("proposal_undone", u.IncidentID, u.Host, "ok", fmt.Sprintf("proposal=%s sha=%s %s", u.ProposalID, sha, res.Reason))
	}
	s.publishResult(res)
	if err == nil {
		s.pushState(u.Host)
	}
}

// unsigned gives those of files whose content at HEAD has no co-signature.
func (s *Steward) unsigned(host string, files []string) (l []string) {
	for _, f := range files {
		content, err := s.fileAt("HEAD", f)
		if err != nil || s.peerApproval(host, f, ContentHash(content)) == nil {
			l = append(l, f)
		}
	}
	return l
}

func (s *Steward) undo(ctx context.Context, u Undo) (sha string, files []string, err error) {
	if u.Host == "" || u.Host != protocol.SanitizeToken(u.Host) || u.ProposalID == "" || u.ProposalID != protocol.SanitizeToken(u.ProposalID) {
		return "", nil, errors.New("invalid host or proposal_id")
	}
	if err := s.nc.MayAct(ctx, "commit", u.Host, s.cfg.Host, u.Host); err != nil {
		return "", nil, err
	}
	s.repo.Lock()
	defer s.repo.Unlock()
	// Asked from Git, so that it also works after a restart of the Steward.
	prefix := fmt.Sprintf("hosts/%s/", u.Host)
	list, err := s.git("log", "-50", "--no-merges", "--format=%H%x00%ct%x00%B%x01", "--", prefix)
	if err != nil {
		return "", nil, err
	}
	commit := ""
	for _, entry := range strings.Split(list, "\x01") {
		f := strings.SplitN(strings.TrimSpace(entry), "\x00", 3)
		if len(f) != 3 || !strings.HasPrefix(f[2], fmt.Sprintf("rhizod-agent(%s): ", u.Host)) ||
			!strings.Contains(f[2]+"\n", "\nProposal-ID: "+u.ProposalID+"\n") {
			continue
		}
		at, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || time.Since(time.Unix(at, 0)) > MaxUndoAge {
			return "", nil, errors.New("the change is too old to be taken back without a person")
		}
		commit = f[0]
		break
	}
	if commit == "" {
		return "", nil, errors.New("this host has no such change")
	}
	names, err := s.git("diff-tree", "--no-commit-id", "--name-only", "-r", "-z", commit)
	if err != nil {
		return "", nil, err
	}
	files = strings.Split(strings.TrimSuffix(names, "\x00"), "\x00")
	for _, f := range files {
		if !strings.HasPrefix(f, prefix) {
			return "", nil, fmt.Errorf("the change is not only for this host: %q", f)
		}
		last, err := s.git("log", "-1", "--format=%H", "--", f)
		if err != nil {
			return "", nil, err
		}
		if strings.TrimSpace(last) != commit {
			return "", nil, fmt.Errorf("%s was changed again since then", f)
		}
	}
	diff, err := s.git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--binary", "--full-index", commit, commit+"^")
	if err != nil {
		return "", nil, err
	}
	sha, err = s.commitDiff(u.ProposalID, u.Host, diff, fmt.Sprintf("rhizod-undo(%s): the last change did not help\n\nUndoes-Proposal: %s\nUndoes-Commit: %s\nGate-Host: %s\n",
		u.Host, u.ProposalID, commit, s.cfg.Host))
	return sha, files, err
}

func (s *Steward) applyAndCommit(ctx context.Context, req ReviewRequest, v PeerVerdict) (string, error) {
	if !s.gate.Allow("commit", req.Proposal.Host) {
		return "", fmt.Errorf("authority denied commit")
	}

	p := req.Proposal
	if err := s.nc.MayAct(ctx, "commit", p.Host, s.cfg.Host, p.Host); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("rhizod-agent(%s): %s\n\nIncident-ID: %s\nProposal-ID: %s\nProposal-Digest: %s\nProposer: %s (%s)\nProposer-Sig: %s\nGate-Host: %s\nGate-Sig: %s\nPeer-Reviewer: %s (%s)\nPeer-Model: %s\nPeer-Sig: %s\n",
		p.Host, strings.TrimSpace(p.SymptomSummary),
		p.IncidentID, p.ProposalID, p.Digest(),
		p.Host, p.Hypervisor, p.ProposerSig,
		req.GateHost, req.GateSig,
		v.ReviewerHost, v.ReviewerHypervisor, v.Model, v.PeerSig,
	)
	s.repo.Lock()
	defer s.repo.Unlock()
	if req.BaseCommit == "" {
		return "", errors.New("the review names no base commit")
	}
	if err := s.checkBaseCommit(req.BaseCommit); err != nil {
		return "", err
	}
	pairs, err := s.coSigned(req, v)
	if err != nil {
		return "", err
	}
	if err := s.keepPeerApprovals(p.Host, pairs); err != nil {
		return "", err
	}
	return s.commitDiff(p.ProposalID, p.Host, p.Diff, msg)
}

// coSigned checks that the reviewer has signed exactly what the change makes, and what it replaces.
func (s *Steward) coSigned(req ReviewRequest, v PeerVerdict) (map[string]peerPair, error) {
	now := time.Now()
	changes, err := req.changes(now)
	if err != nil {
		return nil, err
	}
	pairs := make(map[string]peerPair, len(changes))
	for _, c := range changes {
		pair := peerPair{v.PeerApprovals[c.path], v.UndoApprovals[c.path]}
		if err := pair.Approval.Verify(s.trust, req.Proposal.Host, c.path, []byte(c.after), now); err != nil {
			return nil, fmt.Errorf("co-signature of %s: %w", c.path, err)
		}
		if err := pair.Undo.Verify(s.trust, req.Proposal.Host, c.path, []byte(c.before), now); err != nil {
			return nil, fmt.Errorf("co-signature for taking back %s: %w", c.path, err)
		}
		a, u := pair.Approval, pair.Undo
		if a.From != v.ReviewerHost || u.From != v.ReviewerHost || a.Commit != req.BaseCommit || u.Commit != req.BaseCommit ||
			a.Undoes != "" || u.Undoes != a.SHA256 || a.Issued != u.Issued {
			return nil, fmt.Errorf("the co-signatures of %s do not belong to this review", c.path)
		}
		pairs[c.path] = pair
	}
	return pairs, nil
}

// commitDiff commits a diff, or leaves the repository as it was. The caller holds repo.
func (s *Steward) commitDiff(id, host, diff, msg string) (string, error) {
	// apply --index compares owner and times with what git remembers. After a chown or a restored backup they differ.
	// It also fails for a file that was really changed. Whether that matters is for apply to say.
	_, _ = s.git("update-index", "-q", "--refresh")
	applyCmd := s.apply("--index")
	applyCmd.Stdin = strings.NewReader(diff)
	if out, err := applyCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git apply --index: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		// Left in the working tree, the change would make every later one for this file fail.
		undo := s.apply("--index", "-R")
		undo.Stdin = strings.NewReader(diff)
		if out, err := undo.CombinedOutput(); err != nil {
			log.Printf("rhizod steward: proposal %s is not committed and still in the working tree: %s (%v)", id, strings.TrimSpace(string(out)), err)
		}
	}()
	if !s.gate.Allow("commit", host) {
		return "", fmt.Errorf("authority denied commit")
	}
	commitCmd := exec.Command("git", "-C", s.cfg.RepoDir, "commit", "-m", msg)
	if out, err := commitCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git commit: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	committed = true
	shaOut, err := exec.Command("git", "-C", s.cfg.RepoDir, "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(shaOut)), nil
}

func (s *Steward) reject(ctx context.Context, p Proposal, start time.Time, reason, event string) {
	end := time.Now().UTC()
	s.audit(event, p.IncidentID, p.Host, "rejected", reason)
	if s.oc != nil && p.IncidentID != "" {
		s.oc.CreateSpan(ctx, opik.Span{
			TraceID:   p.IncidentID,
			Name:      "steward:policy_gate",
			Type:      "guardrail",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"proposal_id": p.ProposalID, "host": p.Host, "files": p.Files},
			Output:    map[string]any{"decision": "reject", "reason": reason},
		})
	}
	s.publishResult(ProposalResult{
		ProposalID: p.ProposalID,
		IncidentID: p.IncidentID,
		Host:       p.Host,
		Status:     "rejected",
		Reason:     reason,
		Timestamp:  end,
	})
}

func (s *Steward) publishResult(res ProposalResult) {
	if err := s.sign.Publish(s.nc.Conn(), envelope.Result, ResultSubject(res.ProposalID), res); err != nil {
		log.Printf("rhizod steward: result of %s not sent: %v", res.ProposalID, err)
	}
}

func (s *Steward) audit(event, incID, host, result, detail string) {
	log.Printf("rhizod steward event=%s host=%s result=%s detail=%q", event, host, result, detail)
	_ = s.nc.PublishAudit(protocol.AuditEvent{
		Host:       s.cfg.Host,
		Event:      event,
		IncidentID: incID,
		Action:     "gitops",
		Result:     result,
		Detail:     detail,
	})
}
