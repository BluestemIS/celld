package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const (
	StreamEvents    = "MESH_EVENTS"
	StreamProposals = "MESH_PROPOSALS"

	BucketLeases = "mesh_leases"
	BucketState  = "mesh_state"
)

// Symptom reports an observed failure of a dependency or local service.
// It carries strictly structured metadata — never raw untrusted log payloads.
type Symptom struct {
	IncidentID string    `json:"incident_id"`
	Observer   string    `json:"observer"`
	Host       string    `json:"host"`
	Unit       string    `json:"unit,omitempty"`
	Dependency string    `json:"dependency"`
	State      string    `json:"state"`
	Code       string    `json:"code"`
	Timestamp  time.Time `json:"ts"`
}

// Inhibit broadcasts lateral inhibition for an upstream dependency so downstream
// nodes stand down instead of cascade-restarting.
type Inhibit struct {
	IncidentID string    `json:"incident_id"`
	Upstream   string    `json:"upstream"`
	OwnerHost  string    `json:"owner_host"`
	Reason     string    `json:"reason"`
	TTLSeconds int       `json:"ttl_seconds"`
	ExpiresAt  time.Time `json:"expires_at"`
	Timestamp  time.Time `json:"ts"`
}

// Recovered announces that an upstream dependency or local unit is healthy again.
type Recovered struct {
	IncidentID string    `json:"incident_id"`
	Upstream   string    `json:"upstream"`
	OwnerHost  string    `json:"owner_host"`
	Timestamp  time.Time `json:"ts"`
}

// AuditEvent records an autonomous decision or action on the shared audit stream.
type AuditEvent struct {
	Timestamp  time.Time `json:"ts"`
	Host       string    `json:"host"`
	Event      string    `json:"event"`
	IncidentID string    `json:"incident_id,omitempty"`
	Unit       string    `json:"unit,omitempty"`
	Action     string    `json:"action,omitempty"`
	Result     string    `json:"result,omitempty"`
	Detail     string    `json:"detail,omitempty"`

	// Only for the event "action", a record from the journal of the host. ID and Result together name the record.
	ActionID string `json:"action_id,omitempty"`
	Resource string `json:"resource,omitempty"`
	Epoch    uint64 `json:"epoch,omitempty"`
	Purpose  string `json:"purpose,omitempty"`
}

// Heartbeat advertises node health and Safe Island Mode state.
type Heartbeat struct {
	Host       string            `json:"host"`
	Hypervisor string            `json:"hypervisor,omitempty"`
	Timestamp  time.Time         `json:"ts"`
	Healthy    bool              `json:"healthy"`
	SafeIsland bool              `json:"safe_island"`
	Paused     bool              `json:"paused"`
	Units      map[string]string `json:"units,omitempty"`
	Care       *Care             `json:"care,omitempty"`
	Machine    *Machine          `json:"machine,omitempty"`   // only from a hypervisor that looks after its own updates
	Discovery  *Discovery        `json:"discovery,omitempty"` // compact self-discovery summary for peer resolution
}

// Discovery is the compact self-discovery summary a node gossips in its heartbeat
// so peers can resolve outbound connections to host/service names without a central registry.
type Discovery struct {
	Addresses    []string   `json:"addrs,omitempty"`
	Listeners    []Listener `json:"listeners,omitempty"`
	InferredDeps []string   `json:"inferred_deps,omitempty"`
}

// Listener advertises one non-loopback listening service discovered on a host.
type Listener struct {
	Unit     string   `json:"unit,omitempty"`
	Process  string   `json:"process,omitempty"`
	Proto    string   `json:"proto"` // tcp | tcp6
	Port     uint16   `json:"port"`
	Provides []string `json:"provides,omitempty"`
}

// Machine is what one hypervisor must know of the other before it goes down.
type Machine struct {
	Kernel string   `json:"kernel"`           // runs now
	Next   string   `json:"next,omitempty"`   // starts next
	Guests []string `json:"guests,omitempty"` // that run, without replicas
	Busy   []string `json:"busy,omitempty"`   // a backup, a scrub, work of Incus. Not known counts too
	Asked  bool     `json:"asked,omitempty"`  // it has asked for its restart, so it can be gone at any moment
	Bad    *Target  `json:"bad,omitempty"`    // what went wrong here and is not settled
}

// Target is what an update or a restart leads to.
type Target struct {
	Kernel   string   `json:"kernel,omitempty"`
	Packages []string `json:"packages,omitempty"` // "name version"
	Detail   string   `json:"detail,omitempty"`
}

// Care is what a host would do about its own updates, and whether the last night went as it had planned.
type Care struct {
	Decision string    `json:"decision"` // none | update | hold
	Updates  int       `json:"updates"`
	Security int       `json:"security"`
	Restart  bool      `json:"restart"`
	After    []string  `json:"after,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	ScanAt   time.Time `json:"scan_at"`
	Night    string    `json:"night,omitempty"`
	Agrees   bool      `json:"agrees,omitempty"`
	// Update is how the own update of the night stands. One that went wrong stays here until that is settled.
	Update string `json:"update,omitempty"`
	Left   int    `json:"left,omitempty"` // packages that the installer left out of an update that is ok otherwise
	// The window that Decision is for. Without them (up to p1f) nobody knows when the turn of this host is.
	WindowStart time.Time `json:"window_start,omitzero"`
	WindowEnd   time.Time `json:"window_end,omitzero"`
}

// LeaseRecord is stored in mesh_leases KV with an explicit expiry timestamp.
type LeaseRecord struct {
	Owner     string    `json:"owner"`
	ExpiresAt time.Time `json:"expires_at"` // for people. Programs measure TTL on their own clock

	ID       string        `json:"id,omitempty"`    // of one acquisition
	Epoch    uint64        `json:"epoch,omitempty"` // rises with every acquisition, also after a release
	TTL      time.Duration `json:"ttl_ns,omitempty"`
	Purpose  string        `json:"purpose,omitempty"`
	Released bool          `json:"released,omitempty"`
}

// Subject helpers.
func HeartbeatSubject(host string) string { return fmt.Sprintf("mesh.host.%s.heartbeat", host) }
func RecoveredSubject(host string) string { return fmt.Sprintf("mesh.host.%s.recovered", host) }
func SymptomSubject(host, name string) string {
	return fmt.Sprintf("mesh.symptoms.%s.%s", host, SanitizeToken(name))
}
func InhibitSubject(host, name string) string {
	return fmt.Sprintf("mesh.inhibit.%s.%s", host, SanitizeToken(name))
}
func AuditSubject(host string) string { return fmt.Sprintf("mesh.audit.%s", host) }

// KV key helpers.
// KeyLease keeps the dots of name, so that a broker permission can cover the leases of one owner ("warden.hv1.*").
func KeyLease(name string) string {
	parts := strings.Split(name, ".")
	for i, p := range parts {
		parts[i] = SanitizeToken(p)
	}
	return "lease." + strings.Join(parts, ".")
}

// KeyInhibit has the owner in the key. Several hosts can inhibit one dependency, and none can replace another's record.
func KeyInhibit(owner, dep string) string {
	return fmt.Sprintf("inhibit.%s.%s", SanitizeToken(owner), SanitizeToken(dep))
}

// PullReplyPrefix is where the Steward answers the pull requests of host. No stream stores these answers.
func PullReplyPrefix(host string) string { return fmt.Sprintf("mesh.pull.%s.", host) }

func KeyHeartbeat(host string) string { return fmt.Sprintf("hb.%s", SanitizeToken(host)) }

// SanitizeToken converts arbitrary names (like "dev:18123") into safe NATS subject/KV key tokens.
func SanitizeToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	return out
}

// NewIncidentID generates an RFC 9562 UUIDv7 identifier (48-bit unix ms timestamp + random bits),
// usable directly as an Opik trace_id across hosts.
func NewIncidentID() string {
	var b [16]byte
	ms := uint64(time.Now().UTC().UnixMilli())
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], ms)
	copy(b[0:6], tsBytes[2:8])
	_, _ = rand.Read(b[6:16])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122/9562 variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
