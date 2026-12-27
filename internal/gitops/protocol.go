package gitops

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"celld/internal/envelope"
)

// Proposal is a signed, structured configuration change submitted by a host cell.
type Proposal struct {
	ProposalID     string    `json:"proposal_id"`
	IncidentID     string    `json:"incident_id"`
	Host           string    `json:"host"`
	Hypervisor     string    `json:"hypervisor"`
	BaseCommit     string    `json:"base_commit,omitempty"`
	Files          []string  `json:"files"`
	Diff           string    `json:"diff"`
	SymptomSummary string    `json:"symptom_summary"`
	CheckOutput    string    `json:"check_output,omitempty"`
	Timestamp      time.Time `json:"ts"`
	ProposerSig    string    `json:"proposer_sig"`
}

// ReviewRequest is dispatched by the Policy Gate to cross-hypervisor Peer Reviewers.
// It carries strictly structured diff + symptom summary — never raw untrusted logs.
type ReviewRequest struct {
	Proposal   Proposal          `json:"proposal"`
	GateHost   string            `json:"gate_host"`
	GateSig    string            `json:"gate_sig"`
	FileHashes map[string]string `json:"file_hashes,omitempty"` // repo_path -> resulting SHA-256 hex
}

// PeerVerdict is a signed adversarial review verdict from a peer cell on a different hypervisor.
type PeerVerdict struct {
	ProposalID         string                           `json:"proposal_id"`
	ProposalDigest     string                           `json:"proposal_digest"`
	IncidentID         string                           `json:"incident_id"`
	ReviewerHost       string                           `json:"reviewer_host"`
	ReviewerHypervisor string                           `json:"reviewer_hypervisor"`
	Decision           string                           `json:"decision"` // APPROVE | REJECT
	Critique           string                           `json:"critique"`
	Model              string                           `json:"model,omitempty"`
	Timestamp          time.Time                        `json:"ts"`
	PeerSig            string                           `json:"peer_sig"`
	PeerApprovals      map[string]envelope.PeerApproval `json:"peer_approvals,omitempty"`
}

// ProposalResult announces rejection or successful merge of a proposal.
type ProposalResult struct {
	ProposalID   string    `json:"proposal_id"`
	IncidentID   string    `json:"incident_id"`
	Host         string    `json:"host"`
	Status       string    `json:"status"` // merged | rejected | peer_rejected | failed | undone | undo_failed
	Reason       string    `json:"reason,omitempty"`
	CommitSHA    string    `json:"commit_sha,omitempty"`
	Files        []string  `json:"files,omitempty"`
	PeerReviewer string    `json:"peer_reviewer,omitempty"`
	Timestamp    time.Time `json:"ts"`
}

// Undo asks the Steward to take back a merged proposal that did not help its host.
type Undo struct {
	ProposalID string    `json:"proposal_id"`
	IncidentID string    `json:"incident_id"`
	Host       string    `json:"host"`
	Timestamp  time.Time `json:"ts"`
}

// MaxUndoAge is how long after its commit a host can have a change taken back.
const MaxUndoAge = time.Hour

// Subject helpers compatible with existing host-scoped mTLS NATS ACLs.
func SubmitSubject(host string) string { return fmt.Sprintf("mesh.proposals.%s.submit", host) }
func ReviewSubject(proposalID string) string {
	return fmt.Sprintf("mesh.proposals.review.%s", proposalID)
}
func VerdictSubject(host string) string { return fmt.Sprintf("mesh.proposals.%s.verdict", host) }
func ResultSubject(proposalID string) string {
	return fmt.Sprintf("mesh.proposals.result.%s", proposalID)
}
func PullSubject(host string) string  { return fmt.Sprintf("mesh.proposals.%s.pull", host) }
func StateSubject(host string) string { return fmt.Sprintf("mesh.proposals.state.%s", host) }

// PullRequest asks the Steward to reply with a HostState on Reply.
// Using an explicit Reply field avoids JetStream PubAck replies racing NATS Request inboxes.
type PullRequest struct {
	Host  string `json:"host"`
	Reply string `json:"reply"`
}

// HostState is a snapshot, sent in an envelope signed by the Steward, of desired config files under hosts/<host>/ at CommitSHA.
type HostState struct {
	Host      string            `json:"host"`
	CommitSHA string            `json:"commit_sha"`
	Files     map[string]string `json:"files"`
	GateHost  string            `json:"gate_host"`
	Timestamp time.Time         `json:"ts"`

	// Approvals has the signature of the Steward for each of Files. The executor of the host asks for it.
	Approvals map[string]envelope.FileApproval `json:"approvals,omitempty"`
}

// The signatures inside a proposal, a review request and a verdict are the lasting record of who agreed to what.
// They end up in the commit message. The envelope around each message proves that this delivery is fresh.

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// CanonicalBytes returns the signing payload for a Proposal: every field but the signature.
func (p Proposal) CanonicalBytes() []byte {
	fields := []string{p.ProposalID, p.IncidentID, p.Host, p.Hypervisor, p.BaseCommit, p.Diff, p.SymptomSummary, p.CheckOutput, stamp(p.Timestamp)}
	return envelope.Canonical("celld/proposal", append(fields, p.Files...)...)
}

// Digest names the exact content of a proposal. A verdict carries it.
func (p Proposal) Digest() string {
	sum := sha256.Sum256(p.CanonicalBytes())
	return hex.EncodeToString(sum[:])
}

// CanonicalBytes returns the signing payload for the dispatch of a proposal to its reviewers.
func (r ReviewRequest) CanonicalBytes() []byte {
	fields := []string{r.GateHost, r.Proposal.Digest(), r.Proposal.ProposerSig}
	if len(r.FileHashes) > 0 {
		keys := make([]string, 0, len(r.FileHashes))
		for k := range r.FileHashes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fields = append(fields, k+"="+r.FileHashes[k])
		}
	}
	return envelope.Canonical("celld/review", fields...)
}

// CanonicalBytes returns the signing payload for a PeerVerdict: every field but the signature.
func (v PeerVerdict) CanonicalBytes() []byte {
	fields := []string{v.ProposalID, v.ProposalDigest, v.IncidentID, v.ReviewerHost, v.ReviewerHypervisor,
		v.Decision, v.Critique, v.Model, stamp(v.Timestamp)}
	if len(v.PeerApprovals) > 0 {
		keys := make([]string, 0, len(v.PeerApprovals))
		for k := range v.PeerApprovals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fields = append(fields, k+"="+v.PeerApprovals[k].SHA256+":"+v.PeerApprovals[k].Sig)
		}
	}
	return envelope.Canonical("celld/verdict", fields...)
}

// ParseDiffFiles extracts all touched repository-relative file paths from a unified diff.
func ParseDiffFiles(diff string) ([]string, error) {
	seen := make(map[string]bool)
	var files []string
	for _, line := range strings.Split(diff, "\n") {
		var path string
		switch {
		case strings.HasPrefix(line, "--- a/"):
			path = strings.TrimPrefix(line, "--- a/")
		case strings.HasPrefix(line, "+++ b/"):
			path = strings.TrimPrefix(line, "+++ b/")
		case strings.HasPrefix(line, "--- /dev/null"), strings.HasPrefix(line, "+++ /dev/null"):
			continue
		default:
			continue
		}
		path = strings.TrimSpace(path)
		if idx := strings.IndexByte(path, '\t'); idx >= 0 {
			path = path[:idx]
		}
		clean := filepath.ToSlash(filepath.Clean(path))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("invalid diff path %q", path)
		}
		if !seen[clean] {
			seen[clean] = true
			files = append(files, clean)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("diff contains no file headers")
	}
	sort.Strings(files)
	return files, nil
}

// BuildUnifiedDiff generates a clean git-compatible unified diff for one repository file
// changing from oldContent to newContent.
func BuildUnifiedDiff(repoRelPath, oldContent, newContent string) (string, error) {
	dir, err := os.MkdirTemp("", "celld-diff-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)

	oldPath := filepath.Join(dir, "old")
	newPath := filepath.Join(dir, "new")
	if err := os.WriteFile(oldPath, []byte(oldContent), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(newPath, []byte(newContent), 0o600); err != nil {
		return "", err
	}
	cmd := exec.Command("diff", "-u", oldPath, newPath)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			// exit 1 = files differ (expected)
		} else {
			return "", fmt.Errorf("diff -u failed: %w", err)
		}
	}
	if len(out) == 0 {
		return "", nil
	}
	lines := strings.Split(string(out), "\n")
	cleanRel := filepath.ToSlash(filepath.Clean(repoRelPath))
	if len(lines) >= 2 && strings.HasPrefix(lines[0], "--- ") && strings.HasPrefix(lines[1], "+++ ") {
		lines[0] = "--- a/" + cleanRel
		lines[1] = "+++ b/" + cleanRel
	}
	return strings.Join(lines, "\n"), nil
}
