package baseline

import "time"

// Config configures longitudinal per-unit baselines and adaptive reflex tuning.
type Config struct {
	Enabled   bool   `yaml:"enabled"`
	StateFile string `yaml:"state_file"`
	// Adapt enables applying clamped adaptive start_limit_sec, probe_failures, and T2 short-circuiting.
	// When false (default), adaptations run in shadow mode: logged and exported as metrics only.
	Adapt                bool `yaml:"adapt"`
	MinSamples           int  `yaml:"min_samples"`
	MinStartLimitSec     int  `yaml:"min_start_limit_sec"`
	MaxStartLimitSec     int  `yaml:"max_start_limit_sec"`
	MinProbeFailures     int  `yaml:"min_probe_failures"`
	MaxProbeFailures     int  `yaml:"max_probe_failures"`
	RelapseWindowSec     int  `yaml:"relapse_window_sec"`
	ShortCircuitRelapses int  `yaml:"short_circuit_relapses"`
	MaxUnits             int  `yaml:"max_units"`
	MaxEvents            int  `yaml:"max_events"`
}

func (c *Config) applyDefaults() {
	if c.MinSamples <= 0 {
		c.MinSamples = 6
	}
	if c.MinStartLimitSec <= 0 {
		c.MinStartLimitSec = 10
	}
	if c.MaxStartLimitSec <= 0 {
		c.MaxStartLimitSec = 90
	}
	if c.MaxStartLimitSec < c.MinStartLimitSec {
		c.MaxStartLimitSec = c.MinStartLimitSec
	}
	if c.MinProbeFailures <= 0 {
		c.MinProbeFailures = 1
	}
	if c.MaxProbeFailures <= 0 {
		c.MaxProbeFailures = 5
	}
	if c.MaxProbeFailures < c.MinProbeFailures {
		c.MaxProbeFailures = c.MinProbeFailures
	}
	if c.RelapseWindowSec <= 0 {
		c.RelapseWindowSec = 600
	}
	if c.ShortCircuitRelapses <= 0 {
		c.ShortCircuitRelapses = 3
	}
	if c.MaxUnits <= 0 {
		c.MaxUnits = 64
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = 20
	}
}

// OutcomeEvent records one notable reflex or recovery event in a unit's bounded ring buffer.
type OutcomeEvent struct {
	At        time.Time `json:"at"`
	Action    string    `json:"action"` // restart | self_recover | durable_verify | relapse
	Result    string    `json:"result"` // ok | failed | relapsed | transient
	WarmupSec float64   `json:"warmup_sec,omitempty"`
	HeldSec   float64   `json:"held_sec,omitempty"`
}

// UnitProfile holds longitudinal streaming stats and reflex efficacy counters for one unit.
type UnitProfile struct {
	Unit           string `json:"unit"`
	ProbeLatencyMs Stat   `json:"probe_latency_ms"`
	WarmupSec      Stat   `json:"warmup_sec"`
	MTBFSec        Stat   `json:"mtbf_sec"`

	Restarts            int `json:"restarts"`
	Cures               int `json:"cures"`
	Failures            int `json:"failures"`
	Relapses            int `json:"relapses"`
	ConsecutiveRelapses int `json:"consecutive_relapses"`
	TransientRecoveries int `json:"transient_recoveries"`

	AwaitingDurability bool      `json:"awaiting_durability,omitempty"`
	LastRestartAt      time.Time `json:"last_restart_at,omitzero"`
	LastHealthyAt      time.Time `json:"last_healthy_at,omitzero"`
	LastFailureAt      time.Time `json:"last_failure_at,omitzero"`
	FirstSeen          time.Time `json:"first_seen,omitzero"`
	LastSeen           time.Time `json:"last_seen,omitzero"`

	Recent []OutcomeEvent `json:"recent,omitempty"`
}

// Recommendation is the clamped adaptive tuning advice derived from a unit's longitudinal profile.
type Recommendation struct {
	Unit           string `json:"unit"`
	StartLimitSec  int    `json:"start_limit_sec"`
	ProbeFailures  int    `json:"probe_failures"`
	ShortCircuitT2 bool   `json:"short_circuit_t2,omitempty"`
	Adapted        bool   `json:"adapted,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// State is the bounded JSON document persisted on disk for a host.
type State struct {
	Host      string                  `json:"host"`
	UpdatedAt time.Time               `json:"updated_at"`
	Units     map[string]*UnitProfile `json:"units"`
}
