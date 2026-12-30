package gitops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
)

// Proposal is a signed, structured configuration change submitted by a host node.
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

	// BaseSHA256 has the hash of each file on the host before the change, by its path in the repository. With it the
	// proposer signs the whole result and not only the lines in the diff.
	BaseSHA256 map[string]string `json:"base_sha256,omitempty"`
}

// ReviewRequest is dispatched by the Policy Gate to cross-hypervisor Peer Reviewers.
// It carries strictly structured diff + symptom summary — never raw untrusted logs.
type ReviewRequest struct {
	Proposal   Proposal          `json:"proposal"`
	GateHost   string            `json:"gate_host"`
	GateSig    string            `json:"gate_sig"`
	BaseCommit string            `json:"base_commit"` // HEAD when the Steward took the proposal
	Base       map[string]string `json:"base"`        // content of the files at that commit, by path
}

// PeerVerdict is a signed adversarial review verdict from a peer node on a different hypervisor.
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
	PeerApprovals      map[string]envelope.PeerApproval `json:"peer_approvals,omitempty"` // for the new content, by path
	UndoApprovals      map[string]envelope.PeerApproval `json:"undo_approvals,omitempty"` // for taking it back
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
	if len(p.BaseSHA256) == 0 {
		return envelope.Canonical("rhizod/proposal", append(fields, p.Files...)...)
	}
	fields = append(append(fields, strconv.Itoa(len(p.Files))), p.Files...)
	return envelope.Canonical("rhizod/proposal-with-base", appendMap(fields, p.BaseSHA256)...)
}

func appendMap(fields []string, m map[string]string) []string {
	for _, k := range slices.Sorted(maps.Keys(m)) {
		fields = append(fields, k, m[k])
	}
	return fields
}

// Digest names the exact content of a proposal. A verdict carries it.
func (p Proposal) Digest() string {
	sum := sha256.Sum256(p.CanonicalBytes())
	return hex.EncodeToString(sum[:])
}

// CanonicalBytes returns the signing payload for the dispatch of a proposal to its reviewers.
func (r ReviewRequest) CanonicalBytes() []byte {
	return envelope.Canonical("rhizod/review", appendMap([]string{r.GateHost, r.Proposal.Digest(), r.Proposal.ProposerSig, r.BaseCommit}, r.Base)...)
}

// CanonicalBytes returns the signing payload for a PeerVerdict: every field but the signature.
func (v PeerVerdict) CanonicalBytes() []byte {
	fields := []string{v.ProposalID, v.ProposalDigest, v.IncidentID, v.ReviewerHost, v.ReviewerHypervisor,
		v.Decision, v.Critique, v.Model, stamp(v.Timestamp)}
	for _, l := range []struct {
		name string
		m    map[string]envelope.PeerApproval
	}{{"", v.PeerApprovals}, {"undo:", v.UndoApprovals}} {
		for _, k := range slices.Sorted(maps.Keys(l.m)) {
			fields = append(fields, l.name+k+"="+l.m[k].SHA256+":"+l.m[k].Sig)
		}
	}
	return envelope.Canonical("rhizod/verdict", fields...)
}

// MaxProposalAge is how old a proposal may be when it is judged. The Steward waits as long for a verdict.
const MaxProposalAge = MaxPendingAge

// change is what a proposal makes of one file.
type change struct{ path, before, after string }

// changes applies the diff to the base. It gives nothing unless the diff changes exactly the files in the base, all of them
// belong to the proposer, and the proposer has signed for this base. The Steward and the reviewer each ask for themselves.
func (r ReviewRequest) changes(now time.Time) ([]change, error) {
	p := r.Proposal
	if age := now.Sub(p.Timestamp); age > MaxProposalAge || age < -envelope.Skew {
		return nil, fmt.Errorf("the proposal is from %s, that is too old or in the future", stamp(p.Timestamp))
	}
	if !fullCommit.MatchString(r.BaseCommit) {
		return nil, errors.New("no base commit")
	}
	files, _, err := parseDiff(p.Diff)
	if err != nil {
		return nil, err
	}
	if len(r.Base) != len(files) || len(p.BaseSHA256) != len(files) {
		return nil, errors.New("the files in the diff, their content from before and the hashes of the proposer do not belong together (older release?)")
	}
	var out []change
	for _, f := range files {
		before, ok := r.Base[f.path]
		if !ok || !slices.Contains(p.Files, f.path) {
			return nil, fmt.Errorf("diff touches undeclared file %q", f.path)
		}
		if p.Host == "" || !strings.HasPrefix(f.path, "hosts/"+p.Host+"/") {
			return nil, fmt.Errorf("scope violation: %q does not belong to %s", f.path, p.Host)
		}
		if ContentHash(before) != p.BaseSHA256[f.path] {
			return nil, fmt.Errorf("%s is not the same on the host and in the repository", f.path)
		}
		after, err := f.apply(before)
		if err != nil {
			return nil, err
		}
		if before == after {
			return nil, fmt.Errorf("%s does not change", f.path)
		}
		if len(before) > executor.MaxManagedFileSize || len(after) > executor.MaxManagedFileSize {
			return nil, fmt.Errorf("%s has more than %d bytes", f.path, executor.MaxManagedFileSize)
		}
		out = append(out, change{f.path, before, after})
	}
	return out, nil
}

var fullCommit = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// ContentHash is how a content is named in proposals and approvals.
func ContentHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// BuildUnifiedDiff generates a clean git-compatible unified diff for one repository file
// changing from oldContent to newContent.
func BuildUnifiedDiff(repoRelPath, oldContent, newContent string) (string, error) {
	dir, err := os.MkdirTemp("", "rhizod-diff-*")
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
