package gitops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/guard"
)

// EarnedPolicy defines an opt-in, fail-closed shadow-to-auto-apply policy for
// explicitly allowlisted low-risk file classes (matched by filepath.Match pattern).
// Enabled defaults to false; T3 paths rejected by guard.CheckPath, hosts/edge/**,
// and kb/** can never qualify.
type EarnedPolicy struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	MinConsecutiveOK int      `yaml:"min_consecutive_ok" json:"min_consecutive_ok"`
	AllowedClasses   []string `yaml:"allowed_classes,omitempty" json:"allowed_classes,omitempty"`
}

type earnedState struct {
	Streaks         map[string]int `json:"streaks"`
	LastUpdated     time.Time      `json:"last_updated,omitempty"`
	LastResetReason string         `json:"last_reset_reason,omitempty"`
}

// EarnedTracker tracks consecutive successful durable merges per file class.
// Any rejection, undo, rollback, or relapse resets that class's streak to zero.
type EarnedTracker struct {
	mu              sync.Mutex
	policy          EarnedPolicy
	repoDir         string
	stateFile       string
	streaks         map[string]int
	lastUpdated     time.Time
	lastResetReason string
}

// NewEarnedTracker constructs a tracker. It stays fail-closed unless policy.Enabled
// is true and policy.AllowedClasses is non-empty.
func NewEarnedTracker(policy EarnedPolicy, repoDir string) *EarnedTracker {
	if policy.MinConsecutiveOK <= 0 {
		policy.MinConsecutiveOK = 5
	}
	policy.AllowedClasses = slices.Clone(policy.AllowedClasses)
	return &EarnedTracker{
		policy:  policy,
		repoDir: repoDir,
		streaks: make(map[string]int),
	}
}

// SetStateFile enables atomic JSON persistence at path and loads any existing state.
func (t *EarnedTracker) SetStateFile(path string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stateFile = strings.TrimSpace(path)
	if t.stateFile == "" {
		return nil
	}
	return t.loadLocked()
}

func (t *EarnedTracker) loadLocked() error {
	data, err := os.ReadFile(t.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st earnedState
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	if st.Streaks == nil {
		st.Streaks = make(map[string]int)
	}
	t.streaks = st.Streaks
	t.lastUpdated = st.LastUpdated
	t.lastResetReason = st.LastResetReason
	return nil
}

func (t *EarnedTracker) saveLocked() error {
	if t.stateFile == "" {
		return nil
	}
	raw, err := json.Marshal(earnedState{
		Streaks:         t.streaks,
		LastUpdated:     t.lastUpdated,
		LastResetReason: t.lastResetReason,
	})
	if err != nil {
		return err
	}
	return durable.Replace(t.stateFile, raw, 0o600)
}

// isPermanentlyExcluded blocks high-risk paths regardless of allowlist configuration.
func isPermanentlyExcluded(cleanPath string) string {
	p := strings.TrimPrefix(strings.ToLower(cleanPath), "./")
	switch {
	case strings.HasPrefix(p, "hosts/edge/") || p == "hosts/edge":
		return "permanently excluded path: hosts/edge/"
	case strings.HasPrefix(p, "kb/") || p == "kb":
		return "permanently excluded path: kb/"
	}
	return ""
}

// matchClass returns the first allowlisted class pattern matching path, or "".
func (t *EarnedTracker) matchClass(path string) string {
	clean := filepath.ToSlash(strings.TrimSpace(path))
	for _, pat := range t.policy.AllowedClasses {
		if ok, err := filepath.Match(pat, clean); err == nil && ok {
			return pat
		}
		if strings.HasSuffix(pat, "/**") && strings.HasPrefix(clean, strings.TrimSuffix(pat, "**")) {
			return pat
		}
	}
	return ""
}

// RecordOutcome updates the consecutive-success streak for every allowlisted class
// touched by files. ok=false (rejection, rollback, undo, or relapse) resets the streak to 0.
func (t *EarnedTracker) RecordOutcome(files []string, ok bool) {
	t.RecordOutcomeWithReason(files, ok, "")
}

// RecordOutcomeWithReason updates streaks and persists state (if configured),
// recording reason whenever a streak is reset.
func (t *EarnedTracker) RecordOutcomeWithReason(files []string, ok bool, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := make(map[string]bool)
	changed := false
	for _, f := range files {
		cls := t.matchClass(f)
		if cls == "" || seen[cls] {
			continue
		}
		seen[cls] = true
		changed = true
		if ok {
			t.streaks[cls]++
		} else {
			t.streaks[cls] = 0
			if reason != "" {
				t.lastResetReason = reason
			}
		}
	}
	if changed {
		t.lastUpdated = time.Now().UTC()
		_ = t.saveLocked()
	}
}

// Streak returns the current consecutive-success count for a class pattern.
func (t *EarnedTracker) Streak(classPattern string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streaks[classPattern]
}

// LastResetReason returns the most recent reason a streak was demoted to zero.
func (t *EarnedTracker) LastResetReason() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastResetReason
}

// CanAutoApply reports whether a proposal touching files qualifies for earned
// auto-apply under the policy. It fails closed on disabled policy, empty files,
// T3/guarded paths, hosts/edge/**, kb/**, unlisted classes, or insufficient streaks.
func (t *EarnedTracker) CanAutoApply(files []string) (bool, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.policy.Enabled {
		return false, "earned auto-apply is disabled"
	}
	if len(t.policy.AllowedClasses) == 0 {
		return false, "no allowed_classes configured"
	}
	if len(files) == 0 {
		return false, "proposal has no files"
	}
	for _, f := range files {
		clean := filepath.ToSlash(strings.TrimSpace(f))
		if why := isPermanentlyExcluded(clean); why != "" {
			return false, why
		}
		if why := guard.CheckPath(f, t.repoDir, t.repoDir, true); why != "" {
			return false, "guarded path: " + why
		}
		cls := t.matchClass(f)
		if cls == "" {
			return false, "file not in allowed_classes: " + f
		}
		if t.streaks[cls] < t.policy.MinConsecutiveOK {
			return false, "insufficient consecutive approvals for class: " + cls
		}
	}
	return true, ""
}
