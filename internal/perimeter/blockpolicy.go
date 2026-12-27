package perimeter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// MaxBlockTTL caps how long a single autonomous perimeter block entry may live.
const MaxBlockTTL = 24 * time.Hour

// BlockRequest is a single-host block request evaluated against the block policy.
type BlockRequest struct {
	RequestID string        `json:"request_id"`
	Target    string        `json:"target"` // single IP or host prefix (/32 or /128 only)
	Owner     string        `json:"owner"`
	Reason    string        `json:"reason"`
	TTL       time.Duration `json:"ttl"`
}

// BlockEntry represents one persisted PF table entry with explicit owner and expiry.
type BlockEntry struct {
	Target    string `json:"target"`
	Owner     string `json:"owner"`
	RequestID string `json:"request_id"`
	ExpiresAt int64  `json:"expires_at"` // Unix milliseconds (0 = operator-managed, never auto-expired)
}

// BlockPolicy defines protected addresses and shared proxies that autonomous blocks may never touch.
type BlockPolicy struct {
	Protected []netip.Prefix
}

// DefaultBlockPolicy protects loopback, RFC1918 private LANs, and link-local ranges.
func DefaultBlockPolicy(extraProtected ...string) (BlockPolicy, error) {
	defaults := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"::1/128",
		"fe80::/10",
		"fc00::/7",
	}
	var p BlockPolicy
	for _, raw := range append(defaults, extraProtected...) {
		pfx, err := parseAddrOrPrefix(raw)
		if err != nil {
			return BlockPolicy{}, fmt.Errorf("invalid protected entry %q: %w", raw, err)
		}
		p.Protected = append(p.Protected, pfx)
	}
	return p, nil
}

func parseAddrOrPrefix(raw string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
	}
	return netip.ParsePrefix(raw)
}

// BlockLedger is a fake/reconcilable PF table with owner tracking, replay protection, and disk persistence.
type BlockLedger struct {
	mu      sync.Mutex
	policy  BlockPolicy
	path    string
	entries map[string]BlockEntry
	seenReq map[string]bool
	now     func() time.Time
}

// OpenBlockLedger loads persisted entries from path (if present).
func OpenBlockLedger(path string, policy BlockPolicy) (*BlockLedger, error) {
	l := &BlockLedger{
		policy:  policy,
		path:    path,
		entries: make(map[string]BlockEntry),
		seenReq: make(map[string]bool),
		now:     time.Now,
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	var saved struct {
		Entries map[string]BlockEntry `json:"entries"`
		SeenReq map[string]bool       `json:"seen_req"`
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, err
	}
	if saved.Entries != nil {
		l.entries = saved.Entries
	}
	if saved.SeenReq != nil {
		l.seenReq = saved.SeenReq
	}
	return l, nil
}

func (l *BlockLedger) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(struct {
		Entries map[string]BlockEntry `json:"entries"`
		SeenReq map[string]bool       `json:"seen_req"`
	}{Entries: l.entries, SeenReq: l.seenReq}, "", "  ")
	if err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// SeedOperatorEntry records a permanent operator-owned entry that autonomous reconciliation never removes.
func (l *BlockLedger) SeedOperatorEntry(target, owner string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	pfx, err := parseAddrOrPrefix(target)
	if err != nil {
		return err
	}
	l.entries[pfx.Masked().String()] = BlockEntry{Target: pfx.Masked().String(), Owner: owner, ExpiresAt: 0}
	return l.saveLocked()
}

// Apply validates req against policy, replay, TTL bounds, and broker availability before inserting into the table.
func (l *BlockLedger) Apply(req BlockRequest, brokerConnected bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !brokerConnected {
		return errors.New("broker disconnected: refusing new autonomous block")
	}
	if req.RequestID == "" || req.Owner == "" || req.Target == "" {
		return errors.New("request_id, owner, and target are required")
	}
	if l.seenReq[req.RequestID] {
		return fmt.Errorf("replayed request_id %q", req.RequestID)
	}
	if req.TTL <= 0 || req.TTL > MaxBlockTTL {
		return fmt.Errorf("ttl %s out of bounds", req.TTL)
	}
	pfx, err := parseAddrOrPrefix(req.Target)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", req.Target, err)
	}
	pfx = pfx.Masked()
	if !pfx.IsSingleIP() {
		return fmt.Errorf("broad prefix %q rejected: only single host (/32 or /128) allowed", req.Target)
	}
	addr := pfx.Addr()
	for _, prot := range l.policy.Protected {
		if prot.Contains(addr) {
			return fmt.Errorf("protected address %q rejected by %s", req.Target, prot)
		}
	}
	key := pfx.String()
	if cur, ok := l.entries[key]; ok && cur.Owner != req.Owner {
		return fmt.Errorf("target %q already owned by %q", key, cur.Owner)
	}
	l.entries[key] = BlockEntry{
		Target:    key,
		Owner:     req.Owner,
		RequestID: req.RequestID,
		ExpiresAt: l.now().Add(req.TTL).UnixMilli(),
	}
	l.seenReq[req.RequestID] = true
	return l.saveLocked()
}

// Reconcile expires only entries owned by owner whose TTL has passed, leaving other owners untouched.
func (l *BlockLedger) Reconcile(owner string) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var expired []string
	for k, e := range l.entries {
		if e.Owner != owner || e.ExpiresAt == 0 {
			continue
		}
		if !now.Before(time.UnixMilli(e.ExpiresAt)) {
			delete(l.entries, k)
			expired = append(expired, k)
		}
	}
	if len(expired) > 0 {
		if err := l.saveLocked(); err != nil {
			return expired, err
		}
	}
	return expired, nil
}
