package warden

import (
	"fmt"
	"time"
)

// Each of these messages travels in a signed envelope (package envelope). The body holds no signature.

// ReportInterval is the time between two reports of a guest that has no answer.
const ReportInterval = 5 * time.Second

const (
	// SnapshotRequestWildcard matches snapshot requests from any guest host.
	// It fits strictly inside existing host-scoped ACLs (mesh.host.<host>.>).
	SnapshotRequestWildcard = "mesh.host.*.warden.snapshot_req"

	// BootVerifiedWildcard matches BootVerified confirmations from any guest host.
	BootVerifiedWildcard = "mesh.host.*.warden.boot_verified"
)

// SnapshotRequestSubject returns the publish subject for a host's snapshot requests.
func SnapshotRequestSubject(host string) string {
	return fmt.Sprintf("mesh.host.%s.warden.snapshot_req", host)
}

// SnapshotGrantSubject returns the subject where a hypervisor warden publishes its grant reply.
func SnapshotGrantSubject(hv, reqID string) string {
	return fmt.Sprintf("mesh.host.%s.warden.grant.%s", hv, reqID)
}

// BootVerifiedSubject returns the publish subject for a host's BootVerified confirmation.
func BootVerifiedSubject(host string) string {
	return fmt.Sprintf("mesh.host.%s.warden.boot_verified", host)
}

// SnapshotRequest is a request from a guest node asking its parent hypervisor
// Warden to take a ZFS snapshot and arm an autonomous rollback timer.
type SnapshotRequest struct {
	RequestID        string    `json:"request_id"`
	IncidentID       string    `json:"incident_id"`
	Host             string    `json:"host"`
	Hypervisor       string    `json:"hypervisor"`
	Instance         string    `json:"instance"`
	Reason           string    `json:"reason"`
	RollbackAfterSec int       `json:"rollback_after_sec"`
	Timestamp        time.Time `json:"ts"`
}

// SnapshotGrant is the hypervisor Warden's approval or denial of a SnapshotRequest.
type SnapshotGrant struct {
	RequestID    string `json:"request_id"`
	IncidentID   string `json:"incident_id"`
	Hypervisor   string `json:"hypervisor"`
	Instance     string `json:"instance"`
	Approved     bool   `json:"approved"`
	SnapshotName string `json:"snapshot_name,omitempty"`
	// ExpiresAt is the deadline for the report of the guest. RestoreUntil is the end of the permission to roll back.
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	RestoreUntil time.Time `json:"restore_until,omitempty"`
	// State is the state of the recovery. It also comes as the answer to each report of the guest.
	State     string    `json:"state,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Timestamp time.Time `json:"ts"`
}

// BootVerified is a confirmation from a guest node reporting whether a change succeeded.
// Healthy=true stops the rollback, Healthy=false starts it. The guest repeats it every ReportInterval, each time as a new
// message, until a SnapshotGrant with its RequestID and another State than Armed answers.
type BootVerified struct {
	RequestID  string    `json:"request_id"`
	IncidentID string    `json:"incident_id"`
	Host       string    `json:"host"`
	Hypervisor string    `json:"hypervisor"`
	Instance   string    `json:"instance"`
	Healthy    bool      `json:"healthy"`
	Detail     string    `json:"detail,omitempty"`
	Timestamp  time.Time `json:"ts"`
}
