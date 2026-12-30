package envelope

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MaxMaintenanceExceptionTTL caps how long a single signed maintenance exception may remain active.
const MaxMaintenanceExceptionTTL = 4 * time.Hour

// MaintenanceException is a signed, time-bounded scope authorizing suppression of only matching
// automated actions during planned maintenance. It never suppresses security visibility,
// threat alerts, or unrelated failures.
type MaintenanceException struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	Host      string   `json:"host"`
	Unit      string   `json:"unit"`
	Actions   []string `json:"actions"` // exact operation names allowed to be suppressed (e.g. "restart_unit")
	Reason    string   `json:"reason"`
	From      string   `json:"from"`
	Role      string   `json:"role"`
	Issued    int64    `json:"iat"`        // Unix milliseconds
	ExpiresAt int64    `json:"expires_at"` // Unix milliseconds
	Sig       string   `json:"sig"`
}

func (m MaintenanceException) signed() []byte {
	actions := slices.Clone(m.Actions)
	slices.Sort(actions)
	return Canonical(
		"rhizod/maintenance-exception",
		strconv.Itoa(m.V),
		m.ID,
		m.Host,
		m.Unit,
		strings.Join(actions, ","),
		m.Reason,
		m.From,
		m.Role,
		strconv.FormatInt(m.Issued, 10),
		strconv.FormatInt(m.ExpiresAt, 10),
	)
}

// SignMaintenanceException issues a signed maintenance exception valid until issued + ttl.
// Only a Steward or Reviewer may sign maintenance exceptions.
func (s *Signer) SignMaintenanceException(id, host, unit string, actions []string, reason string, ttl time.Duration) (MaintenanceException, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return MaintenanceException{}, errors.New("no signing key")
	}
	if s.role != Steward && s.role != Reviewer {
		return MaintenanceException{}, fmt.Errorf("a %s may not sign maintenance exceptions", s.role)
	}
	if id == "" || host == "" || unit == "" || len(actions) == 0 {
		return MaintenanceException{}, errors.New("id, host, unit, and actions are required")
	}
	if ttl <= 0 || ttl > MaxMaintenanceExceptionTTL {
		return MaintenanceException{}, fmt.Errorf("ttl %s out of bounds (must be >0 and <=%s)", ttl, MaxMaintenanceExceptionTTL)
	}
	now := s.now()
	sortedActions := slices.Clone(actions)
	slices.Sort(sortedActions)
	m := MaintenanceException{
		V:         Version,
		ID:        id,
		Host:      host,
		Unit:      unit,
		Actions:   sortedActions,
		Reason:    reason,
		From:      s.host,
		Role:      s.role,
		Issued:    now.UnixMilli(),
		ExpiresAt: now.Add(ttl).UnixMilli(),
	}
	m.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, m.signed()))
	return m, nil
}

// Verify checks signature, trusted sender/role, bounds, clock skew, expiry, and revocation.
func (m *MaintenanceException) Verify(keys Keys, revoked map[string]bool, now time.Time) error {
	refuse := func(reason, format string, args ...any) error { return &Refused{reason, fmt.Sprintf(format, args...)} }
	if keys == nil {
		return refuse("setup", "no trusted keys")
	}
	if m == nil {
		return refuse("unsigned", "no maintenance exception")
	}
	if m.V != Version {
		return refuse("version", "maintenance exception has version %d", m.V)
	}
	if m.Role != Steward && m.Role != Reviewer {
		return refuse("role", "role %q may not sign maintenance exceptions", m.Role)
	}
	key, known := keys.Key(m.From, m.Role)
	if !known {
		return refuse("sender", "%q is not a trusted host", m.From)
	}
	if key == nil {
		return refuse("role", "%s/%s may not sign maintenance exceptions", m.From, m.Role)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || !ed25519.Verify(key, m.signed(), sig) {
		return refuse("signature", "maintenance exception signature invalid for %s", m.From)
	}
	if revoked != nil && revoked[m.ID] {
		return refuse("revoked", "maintenance exception %q has been revoked", m.ID)
	}
	issued := time.UnixMilli(m.Issued)
	expires := time.UnixMilli(m.ExpiresAt)
	switch {
	case m.ID == "" || m.Host == "" || m.Unit == "" || len(m.Actions) == 0:
		return refuse("scope", "maintenance exception scope is incomplete")
	case issued.After(now.Add(Skew)):
		return refuse("future", "maintenance exception is from %s in the future", issued.Sub(now).Round(time.Second))
	case !expires.After(issued) || expires.Sub(issued) > MaxMaintenanceExceptionTTL:
		return refuse("ttl", "maintenance exception ttl %s out of bounds", expires.Sub(issued))
	case !now.Before(expires):
		return refuse("expired", "maintenance exception %q expired at %s", m.ID, expires.UTC().Format(time.RFC3339))
	}
	return nil
}

// Suppresses reports whether this verified exception authorizes suppressing action on (host, unit) at now.
// Security visibility/threat events are never suppressed.
func (m *MaintenanceException) Suppresses(keys Keys, revoked map[string]bool, host, unit, action string, now time.Time) (bool, error) {
	if strings.HasPrefix(action, "security_") || action == "threat_alert" || action == "audit_log" {
		return false, nil
	}
	if err := m.Verify(keys, revoked, now); err != nil {
		return false, err
	}
	if m.Host != host || m.Unit != unit || !slices.Contains(m.Actions, action) {
		return false, nil
	}
	return true, nil
}
