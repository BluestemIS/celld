// Package discover performs strictly read-only, passive local service and dependency discovery.
// It reads /proc and local interface addresses, cross-references peer heartbeats over NATS,
// and persists a bounded longitudinal inventory without mutating host state.
package discover

import (
	"context"
	"time"
)

// Config configures passive service and dependency discovery on a node.
type Config struct {
	Enabled                  bool     `yaml:"enabled"`
	IntervalSec              int      `yaml:"interval_sec"`
	StateFile                string   `yaml:"state_file"`
	PromoteAfterObservations int      `yaml:"promote_after_observations"`
	EdgeTTLHours             int      `yaml:"edge_ttl_hours"`
	MaxServices              int      `yaml:"max_services"`
	MaxEdges                 int      `yaml:"max_edges"`
	IncludeUnits             []string `yaml:"include_units,omitempty"`
	ExcludeUnits             []string `yaml:"exclude_units,omitempty"`
	// UseInferredInhibition opts into adding stable peer-resolved inferred upstreams
	// to lateral inhibition lookaround. Defaults to false (observe-only).
	UseInferredInhibition bool `yaml:"use_inferred_inhibition"`
}

func (c *Config) applyDefaults() {
	if c.IntervalSec <= 0 {
		c.IntervalSec = 300
	}
	if c.PromoteAfterObservations <= 0 {
		c.PromoteAfterObservations = 6
	}
	if c.EdgeTTLHours <= 0 {
		c.EdgeTTLHours = 72
	}
	if c.MaxServices <= 0 {
		c.MaxServices = 128
	}
	if c.MaxEdges <= 0 {
		c.MaxEdges = 256
	}
}

// ListenPort describes one listening socket belonging to a service or host.
type ListenPort struct {
	Proto    string `json:"proto"` // tcp | tcp6
	Addr     string `json:"addr"`
	Port     uint16 `json:"port"`
	Loopback bool   `json:"loopback,omitempty"`
}

// Service represents a locally discovered systemd unit or listening process.
type Service struct {
	Key          string       `json:"key"` // unit name if known, else "port:<proto>:<port>"
	Unit         string       `json:"unit,omitempty"`
	Process      string       `json:"process,omitempty"`
	Ports        []ListenPort `json:"ports,omitempty"`
	Managed      bool         `json:"managed,omitempty"`
	Provides     []string     `json:"provides,omitempty"`
	FirstSeen    time.Time    `json:"first_seen"`
	LastSeen     time.Time    `json:"last_seen"`
	Observations int          `json:"observations"`
}

// Edge represents a passively observed outbound dependency from this host to a remote endpoint.
type Edge struct {
	Key          string    `json:"key"` // "<localUnit>|<remoteIP>:<remotePort>"
	LocalUnit    string    `json:"local_unit,omitempty"`
	LocalProcess string    `json:"local_process,omitempty"`
	RemoteIP     string    `json:"remote_ip"`
	RemotePort   uint16    `json:"remote_port"`
	PeerHost     string    `json:"peer_host,omitempty"`
	PeerUnit     string    `json:"peer_unit,omitempty"`
	PeerProvides []string  `json:"peer_provides,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Observations int       `json:"observations"`
	Stable       bool      `json:"stable"`
}

// State is the bounded longitudinal discovery state persisted on disk.
type State struct {
	Host      string    `json:"host"`
	ScannedAt time.Time `json:"scanned_at"`
	Addresses []string  `json:"addresses,omitempty"`
	Services  []Service `json:"services,omitempty"`
	Edges     []Edge    `json:"edges,omitempty"`
}

// RawListener is one listening socket observed during a single scan.
type RawListener struct {
	Proto    string
	Addr     string
	Port     uint16
	Loopback bool
	Unit     string
	Process  string
}

// RawOutbound is one outbound established TCP connection observed during a single scan.
type RawOutbound struct {
	LocalUnit    string
	LocalProcess string
	RemoteIP     string
	RemotePort   uint16
}

// RawScan is the raw output of one point-in-time read-only host scan.
type RawScan struct {
	Addresses []string
	Units     []string
	Listeners []RawListener
	Outbound  []RawOutbound
}

// Scanner collects point-in-time read-only host facts.
type Scanner interface {
	Scan(ctx context.Context) (RawScan, error)
}
