package envelope

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// ApprovalTTL is how long after its signature an approval may be used. A node asks for the state of its files
// every minute and gets new approvals with it.
const ApprovalTTL = 5 * time.Minute

// PeerApprovalTTL is much longer: nobody reviews the same content again, and a host that was away or that somebody has
// edited has to get it all the same. Alone it is worth nothing, it always needs a fresh word of the Steward beside it. That
// an older content does not come back with it is for the executor to see, see Older.
const PeerApprovalTTL = 90 * 24 * time.Hour

// PeerApproval is the word of a peer Reviewer that one file of one host may have this exact content. Commit is the one
// that the change was reviewed against.
//
// With each change the Reviewer signs two: one for the new content, and one for the content from before, which only counts
// for taking back this change.
type PeerApproval struct {
	V        int    `json:"v"`
	Host     string `json:"host"`
	RepoPath string `json:"repo_path"`
	SHA256   string `json:"sha256"` // of the content, lowercase hex
	Commit   string `json:"commit"`
	From     string `json:"from"`
	Issued   int64  `json:"iat"` // Unix milliseconds
	Sig      string `json:"sig"`
	Undoes   string `json:"undoes,omitempty"` // hash of the content that this one takes back
}

func (p PeerApproval) signed() []byte {
	fields := []string{strconv.Itoa(p.V), p.Host, p.RepoPath, p.SHA256, p.Commit, p.From, strconv.FormatInt(p.Issued, 10)}
	if p.Undoes != "" {
		return Canonical("rhizod/file-peer-undo", append(fields, p.Undoes)...)
	}
	return Canonical("rhizod/file-peer-approval", fields...)
}

// Older tells whether p comes before an approval that was issued at iat, and undo if that one took a change back. The two of
// one change have the same time, and taking back comes after it.
func (p PeerApproval) Older(iat int64, undo bool) bool {
	return p.Issued < iat || p.Issued == iat && undo && p.Undoes == ""
}

// ApproveFilePeer signs content as the peer-reviewed file repoPath of host. Only a Reviewer can.
func (s *Signer) ApproveFilePeer(host, repoPath, commit string, content []byte) (PeerApproval, error) {
	return s.approvePeer(PeerApproval{Host: host, RepoPath: repoPath, Commit: commit, SHA256: hash(content)})
}

// ApproveChangePeer signs after as the reviewed content, and before as what may come back in its place.
func (s *Signer) ApproveChangePeer(host, repoPath, commit string, before, after []byte) (approval, undo PeerApproval, err error) {
	if approval, err = s.ApproveFilePeer(host, repoPath, commit, after); err != nil {
		return
	}
	undo, err = s.approvePeer(PeerApproval{Host: host, RepoPath: repoPath, Commit: commit, SHA256: hash(before), Undoes: approval.SHA256, Issued: approval.Issued})
	return
}

func (s *Signer) approvePeer(p PeerApproval) (PeerApproval, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return PeerApproval{}, errors.New("no signing key")
	}
	if s.role != Reviewer {
		return PeerApproval{}, fmt.Errorf("a %s may not co-sign files as peer reviewer", s.role)
	}
	p.V, p.From = Version, s.host
	if p.Issued == 0 {
		p.Issued = s.now().UnixMilli()
	}
	p.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, p.signed()))
	return p, nil
}

func hash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Verify checks that a Reviewer signed p for exactly this file and content, and that it still counts.
// The caller must also refuse one that is Older than the last one it used for the file.
func (p *PeerApproval) Verify(keys Keys, host, repoPath string, content []byte, now time.Time) error {
	refuse := func(reason, format string, args ...any) error { return &Refused{reason, fmt.Sprintf(format, args...)} }
	if keys == nil {
		return refuse("setup", "no trusted keys")
	}
	if p == nil {
		return refuse("peer_unsigned", "%s has no peer reviewer approval", repoPath)
	}
	if p.V != Version {
		return refuse("peer_version", "peer approval has version %d", p.V)
	}
	key, known := keys.Key(p.From, Reviewer)
	if !known {
		return refuse("peer_sender", "%q is not a trusted host", p.From)
	}
	if key == nil {
		return refuse("peer_role", "%s may not co-sign files as peer reviewer", p.From)
	}
	sig, err := base64.StdEncoding.DecodeString(p.Sig)
	if err != nil || !ed25519.Verify(key, p.signed(), sig) {
		return refuse("peer_signature", "peer approval that claims to be from %s", p.From)
	}
	issued := time.UnixMilli(p.Issued)
	switch {
	case p.Host != host:
		return refuse("peer_host", "peer approval is for host %q", p.Host)
	case p.RepoPath != repoPath:
		return refuse("peer_path", "peer approval is for %q, not %q", p.RepoPath, repoPath)
	case p.SHA256 != hash(content):
		return refuse("peer_content", "%s was peer-approved with other content", repoPath)
	case p.Commit == "": // an older Reviewer, which signed what the Steward sent
		return refuse("peer_commit", "peer approval names no commit")
	case issued.After(now.Add(Skew)):
		return refuse("peer_future", "peer approval is from %s in the future", issued.Sub(now).Round(time.Second))
	case !now.Before(issued.Add(PeerApprovalTTL)):
		return refuse("peer_expired", "peer approval is %s old, the limit is %s", now.Sub(issued).Round(time.Second), PeerApprovalTTL)
	}
	return nil
}

// FileApproval is the word of the Steward that one file of one host has this content at this commit.
//
// The envelope of a state ends at the node that receives it. An approval goes on to the executor, which does
// not trust the node and checks the signature itself.
type FileApproval struct {
	V        int           `json:"v"`
	Host     string        `json:"host"`
	RepoPath string        `json:"repo_path"`
	SHA256   string        `json:"sha256"` // of the content, lowercase hex
	Commit   string        `json:"commit"`
	From     string        `json:"from"`
	Issued   int64         `json:"iat"` // Unix milliseconds
	Sig      string        `json:"sig"`
	Peer     *PeerApproval `json:"peer,omitempty"`
}

func (a FileApproval) signed() []byte {
	return Canonical("rhizod/file-approval", strconv.Itoa(a.V), a.Host, a.RepoPath, a.SHA256, a.Commit, a.From, strconv.FormatInt(a.Issued, 10))
}

// ApproveFile signs content as the file repoPath of host at commit. Only a Steward can.
func (s *Signer) ApproveFile(host, repoPath, commit string, content []byte) (FileApproval, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return FileApproval{}, errors.New("no signing key")
	}
	if s.role != Steward {
		return FileApproval{}, fmt.Errorf("a %s may not approve files", s.role)
	}
	a := FileApproval{V: Version, Host: host, RepoPath: repoPath, SHA256: hash(content), Commit: commit,
		From: s.host, Issued: s.now().UnixMilli()}
	a.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, a.signed()))
	return a, nil
}

// Verify checks that a Steward signed a for exactly this file and content, and not long ago.
// The caller must also refuse an approval that is older than the last one it used for the file.
func (a *FileApproval) Verify(keys Keys, host, repoPath string, content []byte, now time.Time) error {
	refuse := func(reason, format string, args ...any) error { return &Refused{reason, fmt.Sprintf(format, args...)} }
	if keys == nil {
		return refuse("setup", "no trusted keys")
	}
	if a == nil {
		return refuse("unsigned", "%s has no approval", repoPath)
	}
	if a.V != Version {
		return refuse("version", "approval has version %d", a.V)
	}
	key, known := keys.Key(a.From, Steward)
	if !known {
		return refuse("sender", "%q is not a trusted host", a.From)
	}
	if key == nil {
		return refuse("role", "%s may not approve files", a.From)
	}
	sig, err := base64.StdEncoding.DecodeString(a.Sig)
	if err != nil || !ed25519.Verify(key, a.signed(), sig) {
		return refuse("signature", "approval that claims to be from %s", a.From)
	}
	issued := time.UnixMilli(a.Issued)
	switch {
	case a.Host != host:
		return refuse("host", "approval is for host %q", a.Host)
	case a.RepoPath != repoPath:
		return refuse("path", "approval is for %q, not %q", a.RepoPath, repoPath)
	case a.SHA256 != hash(content):
		return refuse("content", "%s was approved with other content", repoPath)
	case issued.After(now.Add(Skew)):
		return refuse("future", "approval is from %s in the future", issued.Sub(now).Round(time.Second))
	case !now.Before(issued.Add(ApprovalTTL)):
		return refuse("expired", "approval is %s old, the limit is %s", now.Sub(issued).Round(time.Second), ApprovalTTL)
	}
	if a.Peer != nil {
		return a.Peer.Verify(keys, host, repoPath, content, now)
	}
	return nil
}
