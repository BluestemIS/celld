package dashboard

import (
	"time"

	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// BuildInfo identifies the running rhizodash binary.
type BuildInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// ExternalLinks holds cross-links to companion observability UIs.
type ExternalLinks struct {
	Opik    string `json:"opik"`
	Grafana string `json:"grafana"`
}

// ExpectedPeers are the configured parts of the mesh, which the topology shows also while they are away.
type ExpectedPeers struct {
	Brokers     []string `json:"brokers,omitempty"`
	Hypervisors []string `json:"hypervisors,omitempty"`
}

// ReplicaStatus describes one JetStream Raft replica peer.
type ReplicaStatus struct {
	Name    string `json:"name"`
	Current bool   `json:"current"`
	Offline bool   `json:"offline"`
	Lag     uint64 `json:"lag"`
}

// QuorumStatus summarizes the 3-node mTLS NATS JetStream Raft quorum.
type QuorumStatus struct {
	OK                 bool            `json:"ok"`
	Mode               string          `json:"mode"` // cluster | standalone | unknown
	Cluster            string          `json:"cluster,omitempty"`
	Leader             string          `json:"leader,omitempty"`
	ConfiguredReplicas int             `json:"configured_replicas"`
	OnlineReplicas     int             `json:"online_replicas"`
	Replicas           []ReplicaStatus `json:"replicas,omitempty"`
}

// NodeView represents the live merged state of a registered mesh identity.
type NodeView struct {
	Host           string            `json:"host"`
	Hypervisor     string            `json:"hypervisor,omitempty"`
	Healthy        bool              `json:"healthy"`
	Stale          bool              `json:"stale"`
	SafeIsland     bool              `json:"safe_island"`
	Paused         bool              `json:"paused"`
	AgeSeconds     float64           `json:"age_seconds"`
	LastHeartbeat  time.Time         `json:"last_heartbeat"`
	Units          map[string]string `json:"units,omitempty"`
	ActiveInhibit  bool              `json:"active_inhibit"`
	ActiveHealing  bool              `json:"active_healing"`
	WatchedUnits   []UnitStatus      `json:"watched_units,omitempty"`
	Apps           []AppStatus       `json:"apps,omitempty"`
	Care           *protocol.Care    `json:"care,omitempty"`
	UpdateResult   string            `json:"update_result,omitempty"`
	NATSConnected  *bool             `json:"nats_connected,omitempty"`
	LastEventTime  *time.Time        `json:"last_event_time,omitempty"`
	LastEventLabel string            `json:"last_event_label,omitempty"`
}

// AppStatus tracks a container app health probe reported by Prometheus rhizod_app_healthy.
type AppStatus struct {
	Host    string `json:"host"`
	App     string `json:"app"`
	Healthy bool   `json:"healthy"`
}

// UnitStatus tracks a systemd unit / HTTP probe reported by Prometheus rhizod_unit_healthy.
type UnitStatus struct {
	Host    string `json:"host"`
	Unit    string `json:"unit"`
	Healthy bool   `json:"healthy"`
}

// OCIAppStatus tracks an externally monitored OCI container reported by a Hypervisor Warden.
type OCIAppStatus struct {
	Name       string `json:"name"`
	Hypervisor string `json:"hypervisor"`
	Running    bool   `json:"running"`
	Healthy    bool   `json:"healthy"`
}

// ReplicaContainerStatus tracks a stopped/running backup-* replica on a hypervisor.
type ReplicaContainerStatus struct {
	Name       string `json:"name"`
	Hypervisor string `json:"hypervisor"`
	Running    bool   `json:"running"`
}

// RecoveryProbeStatus tracks the latest cross-host recovery probe result for a guest.
type RecoveryProbeStatus struct {
	Instance  string  `json:"instance"`
	OK        bool    `json:"ok"`
	CheckedAt float64 `json:"checked_at,omitempty"`
}

// WardenView summarizes a Hypervisor Warden (one per hypervisor).
type WardenView struct {
	Host            string                   `json:"host"`
	Up              bool                     `json:"up"`
	NATSConnected   bool                     `json:"nats_connected"`
	ZPoolHealthy    bool                     `json:"zpool_healthy"`
	Paused          bool                     `json:"paused"`
	SafeIsland      bool                     `json:"safe_island"`
	ArmedRollbacks  int                      `json:"armed_rollbacks"`
	GrantsTotal     float64                  `json:"grants_total"`
	RollbacksTotal  float64                  `json:"rollbacks_total"`
	OCIApps         []OCIAppStatus           `json:"oci_apps,omitempty"`
	Replicas        []ReplicaContainerStatus `json:"replicas,omitempty"`
	ReplicasRunning int                      `json:"replicas_running"`
	RecoveryProbes  []RecoveryProbeStatus    `json:"recovery_probes,omitempty"`
}

// InterfaceStatus tracks a network interface reported by the FreeBSD perimeter sensor.
type InterfaceStatus struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
}

// ServiceStatus tracks a FreeBSD rc.d service reported by the perimeter sensor.
type ServiceStatus struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
}

// PerimeterView summarizes the read-only FreeBSD firewall perimeter sensor.
type PerimeterView struct {
	Available     bool              `json:"available"`
	Up            bool              `json:"up"`
	NATSConnected bool              `json:"nats_connected"`
	PFEnabled     bool              `json:"pf_enabled"`
	PFUnknown     bool              `json:"pf_unknown,omitempty"` // the sensor cannot tell; PFEnabled says nothing
	PFStates      float64           `json:"pf_states"`
	DNSOK         bool              `json:"dns_ok"`
	Interfaces    []InterfaceStatus `json:"interfaces,omitempty"`
	Services      []ServiceStatus   `json:"services,omitempty"`
}

// LeaseView represents an active (unexpired) entry from mesh_leases KV.
type LeaseView struct {
	Key       string    `json:"key"`
	Owner     string    `json:"owner"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PauseHostView represents a host-scoped pause record.
type PauseHostView struct {
	Host      string    `json:"host"`
	Reason    string    `json:"reason,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	Timestamp time.Time `json:"ts"`
}

// SparkPoint is one timestamped numeric sample for 60-minute SVG sparklines.
type SparkPoint struct {
	Timestamp int64   `json:"t"`
	Value     float64 `json:"v"`
}

// Sparklines bundles 60-minute trend series for hero panels.
type Sparklines struct {
	EventRate60m    []SparkPoint `json:"event_rate_60m"`
	PFStates60m     []SparkPoint `json:"pf_states_60m"`
	HealthyNodes60m []SparkPoint `json:"healthy_nodes_60m"`
}

// StreamEvent is a normalized structured mesh event for the live tail and incident timelines.
type StreamEvent struct {
	Seq        uint64    `json:"seq"`
	Timestamp  time.Time `json:"ts"`
	Subject    string    `json:"subject"`
	Kind       string    `json:"kind"`     // symptom | inhibit | recovered | audit | proposal | verdict | result | warden | heartbeat | review
	Severity   string    `json:"severity"` // info | warn | err
	Host       string    `json:"host,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	Unit       string    `json:"unit,omitempty"`
	Action     string    `json:"action,omitempty"`
	Result     string    `json:"result,omitempty"`
	Summary    string    `json:"summary"`
	Detail     string    `json:"detail,omitempty"`
	Raw        string    `json:"raw,omitempty"`
}

// ProposalView joins a Two-Key GitOps proposal with its gate review, peer verdict, and merge result.
type ProposalView struct {
	ProposalID         string                 `json:"proposal_id"`
	IncidentID         string                 `json:"incident_id"`
	Host               string                 `json:"host"`
	Hypervisor         string                 `json:"hypervisor"`
	Files              []string               `json:"files"`
	Diff               string                 `json:"diff"`
	SymptomSummary     string                 `json:"symptom_summary"`
	Status             string                 `json:"status"` // submitted | in_review | approved | merged | rejected | peer_rejected
	Reason             string                 `json:"reason,omitempty"`
	CommitSHA          string                 `json:"commit_sha,omitempty"`
	GateHost           string                 `json:"gate_host,omitempty"`
	ReviewerHost       string                 `json:"reviewer_host,omitempty"`
	ReviewerHypervisor string                 `json:"reviewer_hypervisor,omitempty"`
	ReviewerModel      string                 `json:"reviewer_model,omitempty"`
	Critique           string                 `json:"critique,omitempty"`
	Decision           string                 `json:"decision,omitempty"`
	Timestamp          time.Time              `json:"ts"`
	UpdatedAt          time.Time              `json:"updated_at"`
	Proposal           *gitops.Proposal       `json:"proposal,omitempty"`
	Review             *gitops.ReviewRequest  `json:"review,omitempty"`
	Verdict            *gitops.PeerVerdict    `json:"verdict,omitempty"`
	ResultObj          *gitops.ProposalResult `json:"result,omitempty"`
}

// IncidentSummary is the lightweight item shown in the Incidents master list.
type IncidentSummary struct {
	IncidentID     string    `json:"incident_id"`
	OpenedAt       time.Time `json:"opened_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	Outcome        string    `json:"outcome"`  // merged | rolled_back | relapsed | escalated | healed | in_progress
	Severity       string    `json:"severity"` // critical | warning | info
	Title          string    `json:"title"`
	RootHost       string    `json:"root_host"`
	Hosts          []string  `json:"hosts"`
	Units          []string  `json:"units,omitempty"`
	InhibitedHosts []string  `json:"inhibited_hosts,omitempty"`
	EventCount     int       `json:"event_count"`
	HasDiff        bool      `json:"has_diff"`
	HasAntibody    bool      `json:"has_antibody"`
	CommitSHA      string    `json:"commit_sha,omitempty"`
	OpikTraceURL   string    `json:"opik_trace_url,omitempty"`
}

// IncidentDetail holds the complete timeline, proposals/diffs, and antibodies for one incident.
type IncidentDetail struct {
	IncidentSummary
	Events     []StreamEvent     `json:"events"`
	Proposals  []ProposalView    `json:"proposals,omitempty"`
	Antibodies []memory.Antibody `json:"antibodies,omitempty"`
}

// Snapshot is the complete read-only state payload served by /api/snapshot and SSE snapshot events.
type Snapshot struct {
	GeneratedAt    time.Time          `json:"generated_at"`
	Build          BuildInfo          `json:"build"`
	Links          ExternalLinks      `json:"links"`
	Expected       ExpectedPeers      `json:"expected"`
	Posture        string             `json:"posture"` // autonomous | degraded | paused | safe_island | nats_offline
	PostureReason  string             `json:"posture_reason"`
	NATSConnected  bool               `json:"nats_connected"`
	NATSError      string             `json:"nats_error,omitempty"`
	PromConnected  bool               `json:"prom_connected"`
	QdrantOK       bool               `json:"qdrant_ok"`
	PausedGlobal   bool               `json:"paused_global"`
	PauseReason    string             `json:"pause_reason,omitempty"`
	PauseUpdatedBy string             `json:"pause_updated_by,omitempty"`
	PausedHosts    []PauseHostView    `json:"paused_hosts,omitempty"`
	Quorum         QuorumStatus       `json:"quorum"`
	Nodes          []NodeView         `json:"nodes"`
	Inhibits       []protocol.Inhibit `json:"inhibits"`
	Leases         []LeaseView        `json:"leases"`
	Units          []UnitStatus       `json:"units"`
	Wardens        []WardenView       `json:"wardens"`
	Perimeter      PerimeterView      `json:"perimeter"`
	Antibodies     []memory.Antibody  `json:"antibodies"`
	Proposals      []ProposalView     `json:"proposals"`
	Incidents      []IncidentSummary  `json:"incidents"`
	RecentEvents   []StreamEvent      `json:"recent_events"`
	Sparklines     Sparklines         `json:"sparklines"`
	Counts         SnapshotCounts     `json:"counts"`
}

// SnapshotCounts summarizes top-level KPI counters.
type SnapshotCounts struct {
	HealthyNodes          int `json:"healthy_nodes"`
	TotalNodes            int `json:"total_nodes"`
	SafeIslandNodes       int `json:"safe_island_nodes"`
	ActiveInhibits        int `json:"active_inhibits"`
	ArmedRollbacks        int `json:"armed_rollbacks"`
	ActiveIncidents       int `json:"active_incidents"`
	CriticalIncidents     int `json:"critical_incidents"`
	AntibodiesTotal       int `json:"antibodies_total"`
	AntibodiesCurated     int `json:"antibodies_curated"`
	AntibodiesVerified    int `json:"antibodies_verified"`
	AntibodiesProvisional int `json:"antibodies_provisional"`
	AntibodiesRelapsed    int `json:"antibodies_relapsed"`
	AntibodiesRevoked     int `json:"antibodies_revoked"`
	AntibodiesLegacy      int `json:"antibodies_legacy"`
	ProposalsTotal        int `json:"proposals_total"`
	ProposalsMerged       int `json:"proposals_merged"`
	EventsBuffered        int `json:"events_buffered"`
}

// HealthResponse is returned by GET /healthz.
type HealthResponse struct {
	Status        string `json:"status"`
	NATSConnected bool   `json:"nats_connected"`
	QuorumOK      bool   `json:"quorum_ok"`
	Posture       string `json:"posture"`
	Nodes         int    `json:"nodes"`
}
