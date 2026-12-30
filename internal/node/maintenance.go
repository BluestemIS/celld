package node

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
)

// MaintenanceSet holds verified, time-bounded signed maintenance exceptions for a node.
// When empty or nil, nothing is suppressed. Security visibility events are never suppressed.
type MaintenanceSet struct {
	mu      sync.RWMutex
	keys    envelope.Keys
	items   map[string]envelope.MaintenanceException
	revoked map[string]bool
}

// NewMaintenanceSet creates an empty maintenance exception set backed by keys.
func NewMaintenanceSet(keys envelope.Keys) *MaintenanceSet {
	return &MaintenanceSet{
		keys:    keys,
		items:   make(map[string]envelope.MaintenanceException),
		revoked: make(map[string]bool),
	}
}

// Add verifies and stores a signed maintenance exception.
func (s *MaintenanceSet) Add(exc envelope.MaintenanceException, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := exc.Verify(s.keys, s.revoked, now); err != nil {
		return err
	}
	s.items[exc.ID] = exc
	return nil
}

// Revoke marks an exception ID as revoked and removes it from active suppressions.
func (s *MaintenanceSet) Revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[id] = true
	delete(s.items, id)
}

// IsSuppressed reports whether any active, valid signed exception suppresses action on (host, unit) at now.
// Expired exceptions are pruned lazily so probes resume automatically.
func (s *MaintenanceSet) IsSuppressed(host, unit, action string, now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, exc := range s.items {
		ok, err := exc.Suppresses(s.keys, s.revoked, host, unit, action, now)
		if err != nil {
			delete(s.items, id)
			continue
		}
		if ok {
			return true
		}
	}
	return false
}

// LoadFile reads JSON-encoded signed maintenance exceptions from path, verifying each against keys.
// A missing file is treated as an empty set.
func (s *MaintenanceSet) LoadFile(path string, now time.Time) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []envelope.MaintenanceException
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, exc := range list {
		_ = s.Add(exc, now) // invalid/expired/revoked entries are dropped fail-closed
	}
	return nil
}

// SaveFile atomically writes active maintenance exceptions to path as JSON.
func (s *MaintenanceSet) SaveFile(path string) error {
	s.mu.RLock()
	list := make([]envelope.MaintenanceException, 0, len(s.items))
	for _, exc := range s.items {
		list = append(list, exc)
	}
	s.mu.RUnlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
