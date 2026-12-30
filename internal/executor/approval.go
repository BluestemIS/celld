package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/envelope"
)

// usedApproval is the newest approval that was used for a file.
type usedApproval struct {
	Issued int64  `json:"iat"`
	SHA256 string `json:"sha256"`
	Commit string `json:"commit"`

	// Of the newest co-signature of a Reviewer that was used. It lives for months, so only this keeps an older content away.
	PeerIssued int64 `json:"peer_iat,omitempty"`
	PeerUndo   bool  `json:"peer_undo,omitempty"`
}

// approvals remembers on disk which approvals were used, by local path. Without it a node could keep an
// approval and put an older version of a file back while that approval has not expired.
type approvals struct {
	path string
	mu   sync.Mutex
}

func (l *approvals) load() (map[string]usedApproval, error) {
	if l.path == "" {
		return nil, errors.New("no file for used approvals")
	}
	used := map[string]usedApproval{}
	data, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return used, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &used)
	}
	if err == nil && used == nil {
		err = errors.New("no content")
	}
	if err != nil {
		return nil, fmt.Errorf("used approvals %s: %w", l.path, err)
	}
	return used, nil
}

// check refuses an approval older than the last one used for target. The same one may be used again,
// so that a change that failed can be repeated.
func (l *approvals) check(target string, a *envelope.FileApproval) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.checkLocked(target, a)
	return err
}

func (l *approvals) checkLocked(target string, a *envelope.FileApproval) (map[string]usedApproval, error) {
	used, err := l.load()
	if err != nil {
		return nil, &envelope.Refused{Reason: "storage", Detail: err.Error()}
	}
	last, ok := used[target]
	if ok && (a.Issued < last.Issued || a.Issued == last.Issued && a.SHA256 != last.SHA256) {
		return nil, &envelope.Refused{Reason: "older", Detail: fmt.Sprintf("a newer approval was used for %s", target)}
	}
	if p := a.Peer; ok && p != nil {
		same := p.Issued == last.PeerIssued && (p.Undoes != "") == last.PeerUndo
		if p.Older(last.PeerIssued, last.PeerUndo) || same && a.SHA256 != last.SHA256 {
			return nil, &envelope.Refused{Reason: "peer_older", Detail: fmt.Sprintf("a newer reviewed content was used for %s", target)}
		}
	}
	return used, nil
}

// use checks again and writes the approval down. Call it before the file changes.
func (l *approvals) use(target string, a *envelope.FileApproval) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	used, err := l.checkLocked(target, a)
	if err != nil {
		return err
	}
	u := usedApproval{Issued: a.Issued, SHA256: a.SHA256, Commit: a.Commit, PeerIssued: used[target].PeerIssued, PeerUndo: used[target].PeerUndo}
	if a.Peer != nil {
		u.PeerIssued, u.PeerUndo = a.Peer.Issued, a.Peer.Undoes != ""
	}
	used[target] = u
	data, err := json.Marshal(used)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(l.path), 0o750)
	}
	if err == nil {
		err = durable.Replace(l.path, data, 0o600)
	}
	if err != nil {
		return &envelope.Refused{Reason: "storage", Detail: err.Error()}
	}
	return nil
}

// approvalDetail is what err says beside its reason, which the caller of deny gives on its own.
func approvalDetail(err error) string {
	var no *Denied
	if errors.As(err, &no) {
		return no.Detail
	}
	return err.Error()
}

func approvalReason(err error) string {
	var no *Denied
	if errors.As(err, &no) {
		return no.Reason
	}
	var r *envelope.Refused
	if errors.As(err, &r) {
		return "approval_" + r.Reason
	}
	return "approval"
}
