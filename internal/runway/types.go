// Package runway tracks rolling resource checkpoints (disk space, inodes, unit RSS/FDs,
// and local TLS certificate expiry), fits linear trends with confidence gating to estimate
// time-to-exhaustion, and learns a 24-hour local load profile for quiet-window scheduling.
package runway

import (
	"context"
	"time"
)

// Config configures local runway forecasting, quiet-window learning, and optional
// Tier-1.5 deterministic preventive actions.
type Config struct {
	Enabled          bool     `yaml:"enabled"`
	StateFile        string   `yaml:"state_file"`
	IntervalSec      int      `yaml:"interval_sec"`
	CheckpointLimit  int      `yaml:"checkpoint_limit"`
	MinWindowMinutes int      `yaml:"min_window_minutes"`
	MinPoints        int      `yaml:"min_points"`
	WarnHours        float64  `yaml:"warn_hours"`
	DiskPaths        []string `yaml:"disk_paths,omitempty"`
	TLSEndpoints     []string `yaml:"tls_endpoints,omitempty"`
	MaxSeries        int      `yaml:"max_series"`

	// Opt-in Tier-1.5 preventive actions (both default to false).
	AutoClean                bool     `yaml:"auto_clean,omitempty"`
	AutoCleanThresholdHours  float64  `yaml:"auto_clean_threshold_hours,omitempty"`
	AutoCleanCooldownSec     int      `yaml:"auto_clean_cooldown_sec,omitempty"`
	AutoReload               bool     `yaml:"auto_reload,omitempty"`
	AutoReloadUnits          []string `yaml:"auto_reload_units,omitempty"`
	AutoReloadThresholdHours float64  `yaml:"auto_reload_threshold_hours,omitempty"`
	AutoReloadCooldownSec    int      `yaml:"auto_reload_cooldown_sec,omitempty"`
	UnitRSSLimitBytes        float64  `yaml:"unit_rss_limit_bytes,omitempty"`
	UnitFDLimit              float64  `yaml:"unit_fd_limit,omitempty"`
}

func (c *Config) applyDefaults() {
	if c.IntervalSec <= 0 {
		c.IntervalSec = 300
	}
	if c.CheckpointLimit <= 0 {
		c.CheckpointLimit = 48
	}
	if c.MinWindowMinutes <= 0 {
		c.MinWindowMinutes = 30
	}
	if c.MinPoints <= 0 {
		c.MinPoints = 6
	}
	if c.WarnHours <= 0 {
		c.WarnHours = 72
	}
	if len(c.DiskPaths) == 0 {
		c.DiskPaths = []string{"/"}
	}
	if c.MaxSeries <= 0 {
		c.MaxSeries = 64
	}
	if c.AutoCleanThresholdHours <= 0 {
		c.AutoCleanThresholdHours = 48
	}
	if c.AutoCleanCooldownSec <= 0 {
		c.AutoCleanCooldownSec = 21600 // 6h
	}
	if c.AutoReloadThresholdHours <= 0 {
		c.AutoReloadThresholdHours = 24
	}
	if c.AutoReloadCooldownSec <= 0 {
		c.AutoReloadCooldownSec = 43200 // 12h
	}
}

// Point is one timestamped resource sample.
type Point struct {
	At    int64   `json:"at"` // unix seconds
	Value float64 `json:"v"`
}

// Series is a bounded rolling checkpoint sequence for one resource metric.
type Series struct {
	Key      string  `json:"key"`
	Kind     string  `json:"kind"` // disk_bytes | disk_inodes | unit_rss | unit_fds
	Target   string  `json:"target"`
	Capacity float64 `json:"capacity,omitempty"`
	Points   []Point `json:"points,omitempty"`
}

// Forecast summarizes the linear-trend time-to-exhaustion estimate for one Series.
type Forecast struct {
	Key           string  `json:"key"`
	Kind          string  `json:"kind"`
	Target        string  `json:"target"`
	Current       float64 `json:"current"`
	Capacity      float64 `json:"capacity,omitempty"`
	SlopePerHour  float64 `json:"slope_per_hour"`
	RunwayHours   float64 `json:"runway_hours"` // -1 when not exhausting or low confidence
	R2            float64 `json:"r2"`
	WindowMinutes float64 `json:"window_minutes"`
	Points        int     `json:"points"`
	Confident     bool    `json:"confident"`
	Warning       bool    `json:"warning"`
}

// CertStatus records the latest expiry reading for a local TLS endpoint.
type CertStatus struct {
	Endpoint  string    `json:"endpoint"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	DaysLeft  float64   `json:"days_left"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

// HourBucket tracks average host load for one local hour of the day (0..23).
type HourBucket struct {
	Samples  int     `json:"samples"`
	LoadMean float64 `json:"load_mean"`
}

// State is the bounded longitudinal runway state persisted on disk.
type State struct {
	Host      string                `json:"host"`
	ScannedAt time.Time             `json:"scanned_at"`
	Series    map[string]*Series    `json:"series"`
	Certs     map[string]CertStatus `json:"certs,omitempty"`
	Hours     [24]HourBucket        `json:"hours"`
}

// DiskSample represents a single filesystem capacity/usage reading.
type DiskSample struct {
	Path        string
	BytesUsed   float64
	BytesTotal  float64
	InodesUsed  float64
	InodesTotal float64
}

// UnitSample represents aggregated RSS/FD usage for a systemd service unit.
type UnitSample struct {
	Unit     string
	RSSBytes float64
	OpenFDs  float64
}

// Snapshot is one point-in-time read-only resource collection.
type Snapshot struct {
	Disks   []DiskSample
	Units   []UnitSample
	Certs   []CertStatus
	Load1   float64
	HasLoad bool
}

// Collector gathers point-in-time read-only local resource samples.
type Collector interface {
	Collect(ctx context.Context, diskPaths, tlsEndpoints []string, watchedUnits []string) (Snapshot, error)
}
