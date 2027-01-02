package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/ai"
	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/baseline"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/discover"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/fleet"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/BluestemIS/rhizod/internal/remedy"
	"github.com/BluestemIS/rhizod/internal/runway"
	"github.com/BluestemIS/rhizod/internal/selfcare"
	"github.com/nats-io/nats.go"
)

// GitOpsConfig configures automatic signed proposal submission and Pull-GitOps convergence.
type GitOpsConfig struct {
	Enabled         bool                 `yaml:"enabled"`
	AutoPropose     bool                 `yaml:"auto_propose"` // an AI session may suggest changes of managed_files
	KeyFile         string               `yaml:"key_file"`
	TrustedKeysFile string               `yaml:"trusted_keys_file"`
	PullEnabled     bool                 `yaml:"pull_enabled"`
	PullIntervalSec int                  `yaml:"pull_interval_sec"`
	GateHost        string               `yaml:"gate_host"`
	SeenFile        string               `yaml:"seen_file"` // messages already used
	ManagedFiles    []gitops.ManagedFile `yaml:"managed_files"`
}

// UnitConfig describes a local systemd unit monitored and healed by this node.
type UnitConfig struct {
	Name      string   `yaml:"name"`
	ProbeURL  string   `yaml:"probe_url,omitempty"`
	Provides  []string `yaml:"provides,omitempty"`
	DependsOn []string `yaml:"depends_on,omitempty"`
	Evidence  []string `yaml:"evidence,omitempty"` // logs and settings that an AI session gets a copy of

	Observe           bool   `yaml:"observe,omitempty"`              // only report this unit, also when the node acts
	ProbeFailures     int    `yaml:"probe_failures,omitempty"`       // so many looks in a row must fail while the unit runs, starts or stops. 0 is 1
	StartLimitSec     int    `yaml:"start_limit_sec,omitempty"`      // so long may it take until it answers after a restart by the node. 0 is 30
	ProbeExpectBody   string `yaml:"probe_expect_body,omitempty"`    // optional substring assertion on probe_url response
	ProbeMaxLatencyMs int    `yaml:"probe_max_latency_ms,omitempty"` // optional latency ceiling in ms on probe_url response
}

const (
	startLimit = 30 // seconds
	// The node looks at nothing else while it waits. Its heartbeat must not get old (2 minutes), nor its inhibitions.
	maxStartLimit = 90
	// So many looks in a row without a state, and the unit counts as unhealthy for everybody who only reads.
	blindLooks = 3
)

func (u UnitConfig) startLimit() time.Duration {
	if u.StartLimitSec <= 0 {
		return startLimit * time.Second
	}
	return time.Duration(u.StartLimitSec) * time.Second
}

func checkUnits(units []UnitConfig) error {
	for _, u := range units {
		if u.StartLimitSec < 0 || u.StartLimitSec > maxStartLimit {
			return fmt.Errorf("units: start_limit_sec of %s must be from 0 to %d", u.Name, maxStartLimit)
		}
	}
	return nil
}

const defaultDepProbeFailures = 3

// DependencyConfig describes an external upstream dependency probed by this node.
type DependencyConfig struct {
	Name          string `yaml:"name"`
	ProbeURL      string `yaml:"probe_url"`
	ProbeFailures int    `yaml:"probe_failures,omitempty"` // consecutive failed probes before publishing unreachable. 0 defaults to 3
}

// AppConfig is something that people use on this host and that systemd knows nothing about, such as a container. It must
// answer before the host updates or restarts itself, and again afterwards. The node never repairs it.
type AppConfig struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

// Config configures a Node daemon.
type Config struct {
	Host                string             `yaml:"host"`
	Hypervisor          string             `yaml:"hypervisor"`
	NATS                mesh.Config        `yaml:"nats"`
	Opik                opik.Config        `yaml:"opik,omitempty"`
	Brain               ai.Config          `yaml:"brain,omitempty"`
	Memory              memory.Config      `yaml:"memory,omitempty"`
	GitOps              GitOpsConfig       `yaml:"gitops,omitempty"`
	SelfCare            selfcare.Config    `yaml:"self_care,omitempty"`
	Discover            discover.Config    `yaml:"discover,omitempty"`
	Baseline            baseline.Config    `yaml:"baseline,omitempty"`
	Runway              runway.Config      `yaml:"runway,omitempty"`
	Undo                UndoConfig         `yaml:"undo,omitempty"`
	MetricsFile         string             `yaml:"metrics_file"`
	ExecutorSocket      string             `yaml:"executor_socket"` // the node itself restarts and writes nothing
	PollIntervalSec     int                `yaml:"poll_interval_sec"`
	LookaroundSec       int                `yaml:"lookaround_sec"`
	InhibitTTLSec       int                `yaml:"inhibit_ttl_sec"`
	CooldownSec         int                `yaml:"cooldown_sec"`
	MaxPerHour          int                `yaml:"max_per_hour"`
	BudgetFile          string             `yaml:"budget_file"` // restarts and repair sessions so far
	VerifyWaitSec       int                `yaml:"verify_wait_sec"`
	DurabilityVerifySec int                `yaml:"durability_verify_sec"`
	DependenciesFile    string             `yaml:"dependencies_file,omitempty"`
	MaintenanceFile     string             `yaml:"maintenance_file,omitempty"`
	Units               []UnitConfig       `yaml:"units"`
	Dependencies        []DependencyConfig `yaml:"dependencies,omitempty"`
	Apps                []AppConfig        `yaml:"apps,omitempty"`
}

type durabilityWatch struct {
	AntibodyID string
	IncidentID string
	Unit       string
	StartedAt  time.Time
	VerifyAt   time.Time
}

// Node runs the sensing, lateral inhibition, and T1/T2 healing loop for one host.
type Node struct {
	cfg         Config
	nc          *mesh.Client
	sys         probe.SystemdRunner
	reflex      *remedy.Engine
	budget      *budget.Ledger
	opik        *opik.Client
	brain       *ai.Runner
	mem         *memory.Client
	converger   *gitops.Converger
	privKey     ed25519.PrivateKey
	sign        *envelope.Signer
	guard       *envelope.Guard // states from the Steward
	metrics     *probe.Metrics
	care        *selfcare.Keeper
	discover    *discover.Keeper
	baseline    *baseline.Keeper
	runway      *runway.Keeper
	breaker     *fleet.Breaker
	hands       executor.Hands
	undo        *undo                // nil without self_care.snapshot
	files       *gitops.Setup        // nil without GitOps
	deps        *DependencyInventory // nil without dependencies_file
	hostDeps    []string             // upstreams from deps affecting cfg.Host
	maintenance *MaintenanceSet      // nil without trusted keys
	probeFn     func(ctx context.Context, url string, timeout time.Duration) (int, error)

	mu                sync.Mutex
	activeIncidents   map[string]string           // unit -> incidentID
	unitStates        map[string]string           // unit -> last systemd state
	missed            map[string]int              // unit -> failed probes in a row while it runs. Only for Tick
	depMissed         map[string]int              // dep -> failed probes in a row. Only for Tick
	blind             map[string]int              // unit -> looks in a row that gave no state. Only for Tick
	lastHealth        map[string]bool             // unit -> healthy when its state was last known. Only for Tick
	apps              []error                     // what each of cfg.Apps last said, nil before the first look. Only for Tick
	inhibitedNow      map[string]bool             // unit -> currently suppressed
	runwayLastClean   time.Time
	runwayLastReload  map[string]time.Time
	runwayActCounts   map[string]int64
	watchdogSeen      map[string]time.Time
	peerRoster        map[string]protocol.Heartbeat
	watchdogLastCheck time.Time
	wasPaused         bool
	trials            string // file for suggested
	durabilityFile    string                      // file for pendingDurability
	suggested         map[string]*suggestion      // unit -> change that waits for its approval
	refused           map[string]string           // unit -> last refusal of the executor that was reported
	skipped           map[string][]string         // unit -> reported reasons why no session ran
	pendingDurability map[string]*durabilityWatch // unit -> provisional antibody watch
}

// New constructs a Node. If sys is nil, ExecSystemd is used, and if exec is nil, the socket of the executor.
func New(cfg Config, nc *mesh.Client, sys probe.SystemdRunner, exec executor.Caller) *Node {
	if exec == nil {
		exec = executor.NewClient(cfg.ExecutorSocket)
	}
	if cfg.PollIntervalSec <= 0 {
		cfg.PollIntervalSec = 5
	}
	if cfg.LookaroundSec <= 0 {
		cfg.LookaroundSec = 5
	}
	if cfg.InhibitTTLSec <= 0 {
		cfg.InhibitTTLSec = 120
	}
	if cfg.VerifyWaitSec <= 0 {
		cfg.VerifyWaitSec = 2
	}
	if cfg.DurabilityVerifySec <= 0 {
		cfg.DurabilityVerifySec = 900
	}
	if sys == nil {
		sys = probe.ExecSystemd{}
	}
	if cfg.NATS.Name == "" {
		cfg.NATS.Name = "rhizod-" + cfg.Host
	}
	ledger := budget.Open(cfg.BudgetFile)
	eng := remedy.New(sys, executor.Hands{Host: cfg.Host, Caller: exec}, remedy.Policy{
		Gate:       nc.Gate(),
		Cooldown:   time.Duration(cfg.CooldownSec) * time.Second,
		MaxPerHour: cfg.MaxPerHour,
		VerifyWait: time.Duration(cfg.VerifyWaitSec) * time.Second,
		Budget:     ledger,
	})
	oc, err := opik.New(cfg.Opik)
	if err != nil {
		log.Printf("rhizod opik disabled: %v", err)
	}
	cfg.Memory.Gate = nc.Gate()
	cfg.Brain.Gate = nc.Gate()
	cfg.Brain.Budget = ledger
	if cfg.Brain.Socket == "" {
		cfg.Brain.Socket = ai.DefaultSocket // the node itself runs no session
	}
	if cfg.GitOps.SeenFile == "" {
		cfg.GitOps.SeenFile = "/var/lib/rhizod/seen-converge.log"
	}
	var files *gitops.Setup
	if g := cfg.GitOps; g.Enabled || g.PullEnabled { // before the next lines turn it off
		files = gitops.NewSetup(gitops.Files(g.KeyFile, g.TrustedKeysFile, g.SeenFile)...)
	}
	if nc.Gate().Mode() != authority.Enforce {
		cfg.Brain.Enabled = false
		cfg.GitOps.Enabled = false
		cfg.GitOps.PullEnabled = false
	}
	mc := memory.New(cfg.Memory)
	var br *ai.Runner
	if cfg.Brain.Enabled {
		br = ai.New(cfg.Brain, oc)
		br.SetMemory(mc)
	}
	var priv ed25519.PrivateKey
	if cfg.GitOps.Enabled || cfg.GitOps.PullEnabled {
		k, kerr := gitops.LoadPrivateKey(cfg.GitOps.KeyFile)
		priv = k
		files.Lost(gitops.PartSigningKey, kerr)
	}
	c := &Node{
		cfg:               cfg,
		nc:                nc,
		sys:               sys,
		reflex:            eng,
		budget:            ledger,
		opik:              oc,
		brain:             br,
		mem:               mc,
		privKey:           priv,
		metrics:           probe.NewMetrics(cfg.MetricsFile),
		probeFn:           probe.ProbeHTTP,
		activeIncidents:   make(map[string]string),
		unitStates:        make(map[string]string),
		inhibitedNow:      make(map[string]bool),
		missed:            make(map[string]int),
		depMissed:         make(map[string]int),
		blind:             make(map[string]int),
		lastHealth:        make(map[string]bool),
		refused:           make(map[string]string),
		skipped:           make(map[string][]string),
		suggested:         make(map[string]*suggestion),
		pendingDurability: make(map[string]*durabilityWatch),
	}
	c.files = files
	if cfg.DependenciesFile != "" {
		if inv, derr := LoadDependencyInventory(cfg.DependenciesFile); derr != nil {
			log.Printf("rhizod dependency inventory disabled (%s): %v", cfg.DependenciesFile, derr)
		} else {
			c.deps = inv
			c.hostDeps = inv.UpstreamsFor(cfg.Host)
		}
	}
	if cfg.GitOps.TrustedKeysFile != "" {
		if tk, terr := gitops.LoadTrustStore(cfg.GitOps.TrustedKeysFile); terr == nil {
			ms := NewMaintenanceSet(tk)
			if cfg.MaintenanceFile != "" {
				if merr := ms.LoadFile(cfg.MaintenanceFile, time.Now().UTC()); merr != nil {
					log.Printf("rhizod maintenance exceptions load skipped (%s): %v", cfg.MaintenanceFile, merr)
				}
			}
			c.maintenance = ms
		}
	}
	c.trials = filepath.Join(filepath.Dir(cfg.BudgetFile), "suggestions.json")
	c.durabilityFile = filepath.Join(filepath.Dir(cfg.BudgetFile), "durability.json")
	c.care = selfcare.New(cfg.SelfCare, c.audit)
	c.discover = newDiscoverKeeper(cfg, nil)
	c.baseline = newBaselineKeeper(cfg)
	c.runway = newRunwayKeeper(cfg, nil)
	c.breaker = fleet.NewBreaker(fleet.BreakerConfig{})
	c.hands = executor.Hands{Host: cfg.Host, Caller: exec}
	if cfg.SelfCare.Act && cfg.SelfCare.Snapshot && nc.Gate().Mode() == authority.Enforce {
		var uerr error
		if c.undo, uerr = newUndo(cfg, nc); uerr != nil {
			log.Printf("rhizod undo: %v. Without a snapshot this host does not update itself", uerr)
		}
	}
	c.sign = envelope.NewSigner(cfg.Host, envelope.Node, priv)
	if cfg.GitOps.PullEnabled {
		ts, terr := gitops.LoadTrustStore(cfg.GitOps.TrustedKeysFile)
		files.Lost(gitops.PartTrustedKeys, terr)
		if terr == nil {
			c.guard, terr = envelope.NewGuard("converge", cfg.GitOps.SeenFile, ts)
			files.Lost(gitops.PartSeenFile, terr)
		}
		if terr == nil {
			c.converger = gitops.NewConverger(cfg.Host, gitops.PullConfig{
				Enabled:      cfg.GitOps.PullEnabled,
				IntervalSec:  cfg.GitOps.PullIntervalSec,
				GateHost:     cfg.GitOps.GateHost,
				ManagedFiles: cfg.GitOps.ManagedFiles,
			}, nc, c.sign, c.guard, exec)
		}
	}
	if cfg.GitOps.AutoPropose && nc.Gate().Mode() == authority.Enforce {
		c.restore()
	}
	if c.mem != nil && nc.Gate().Mode() == authority.Enforce {
		c.restoreDurability()
	}
	return c
}

// SetProbeFunc overrides HTTP probing (used in tests).
func (c *Node) SetProbeFunc(fn func(ctx context.Context, url string, timeout time.Duration) (int, error)) {
	c.probeFn = fn
}

// SetDiscoveryScanner overrides the passive discovery scanner (used in tests).
func (c *Node) SetDiscoveryScanner(sc discover.Scanner) {
	c.discover = newDiscoverKeeper(c.cfg, sc)
}

func newDiscoverKeeper(cfg Config, sc discover.Scanner) *discover.Keeper {
	if !cfg.Discover.Enabled {
		return nil
	}
	dcfg := cfg.Discover
	if dcfg.StateFile == "" && cfg.BudgetFile != "" {
		dcfg.StateFile = filepath.Join(filepath.Dir(cfg.BudgetFile), "discovery.json")
	}
	managed := make(map[string]bool, len(cfg.Units))
	provides := make(map[string][]string, len(cfg.Units))
	for _, u := range cfg.Units {
		managed[u.Name] = true
		if len(u.Provides) > 0 {
			provides[u.Name] = slices.Clone(u.Provides)
		}
	}
	return discover.New(dcfg, cfg.Host, managed, provides, sc)
}

func newBaselineKeeper(cfg Config) *baseline.Keeper {
	if !cfg.Baseline.Enabled {
		return nil
	}
	bcfg := cfg.Baseline
	if bcfg.StateFile == "" && cfg.BudgetFile != "" {
		bcfg.StateFile = filepath.Join(filepath.Dir(cfg.BudgetFile), "baselines.json")
	}
	return baseline.New(bcfg, cfg.Host)
}

func newRunwayKeeper(cfg Config, col runway.Collector) *runway.Keeper {
	if !cfg.Runway.Enabled {
		return nil
	}
	rcfg := cfg.Runway
	if rcfg.StateFile == "" && cfg.BudgetFile != "" {
		rcfg.StateFile = filepath.Join(filepath.Dir(cfg.BudgetFile), "runway.json")
	}
	units := make([]string, 0, len(cfg.Units))
	for _, u := range cfg.Units {
		if u.Name != "" {
			units = append(units, u.Name)
		}
	}
	return runway.New(rcfg, cfg.Host, units, col)
}

// SetRunwayCollector overrides the runway collector (used in tests).
func (c *Node) SetRunwayCollector(col runway.Collector) {
	c.runway = newRunwayKeeper(c.cfg, col)
}

// Run executes the node loop (and the optional Pull-GitOps converger) until ctx is cancelled.
func (c *Node) Run(ctx context.Context) error {
	if err := errors.Join(checkApps(c.cfg.Apps), checkUnits(c.cfg.Units)); err != nil {
		return err
	}
	if c.converger != nil {
		go func() {
			if err := c.converger.Run(ctx); err != nil {
				log.Printf("rhizod converge stopped: %v", err)
			}
		}()
	}
	if sub, err := c.nc.SubscribeAll("mesh.audit.>", func(m *nats.Msg) {
		var ev protocol.AuditEvent
		if json.Unmarshal(m.Data, &ev) == nil {
			c.recordFleetAudit(ev, time.Now().UTC())
		}
	}); err == nil {
		defer func() { _ = sub.Unsubscribe() }()
	}
	c.Tick(ctx)
	ticker := time.NewTicker(time.Duration(c.cfg.PollIntervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			c.Tick(ctx)
		}
	}
}

// Tick executes one complete sense -> inhibit -> act cycle. When ctx ends, everything that it asks fails, which says
// nothing about the host. So it stops there: it reports nothing more, and the last heartbeat and metrics stay as they are.
func (c *Node) Tick(ctx context.Context) {
	if c.nc.Gate().Mode() == authority.Disabled {
		return
	}

	paused, pauseReason, pauseErr := c.nc.IsPaused(ctx, c.cfg.Host)
	if ctx.Err() != nil {
		return
	}
	safeIsland := pauseErr != nil
	c.mu.Lock()
	unpaused := c.wasPaused && !paused && !safeIsland
	c.wasPaused = paused
	c.mu.Unlock()
	if unpaused && c.breaker != nil {
		c.breaker.ResetAll()
	}

	// 1. Check declared upstream dependencies and publish Symptoms when unreachable.
	for _, dep := range c.cfg.Dependencies {
		if _, err := c.probeFn(ctx, dep.ProbeURL, 3*time.Second); err != nil {
			if ctx.Err() != nil {
				return
			}
			limit := dep.ProbeFailures
			if limit <= 0 {
				limit = defaultDepProbeFailures
			}
			if c.depMissed[dep.Name]++; c.depMissed[dep.Name] < limit {
				c.logLocal("dep_probe_missed", dep.Name, fmt.Sprintf("%d of %d: %v", c.depMissed[dep.Name], limit, err))
				continue
			}
			if c.nc.Connected() {
				incID := ""
				if inh, ok, ierr := c.nc.ActiveInhibit(dep.Name); ierr == nil && ok && inh.IncidentID != "" {
					incID = inh.IncidentID
				} else {
					incID = protocol.NewIncidentID()
				}
				_ = c.nc.PublishSymptom(protocol.Symptom{
					IncidentID: incID,
					Observer:   c.cfg.Host,
					Host:       c.cfg.Host,
					Dependency: dep.Name,
					State:      "unreachable",
					Code:       "probe_failed",
				})
			}
		} else {
			delete(c.depMissed, dep.Name)
		}
	}

	// 2. Inspect local watched units.
	unitHealthy := make(map[string]bool, len(c.cfg.Units))
	allHealthy := true
	stateSnapshot := make(map[string]string, len(c.cfg.Units))
	var blind []string
	unwell := 0 // blind ones included

	for _, u := range c.cfg.Units {
		state, healthy, probeErr := c.look(ctx, u)
		if ctx.Err() != nil {
			return
		}
		stateSnapshot[u.Name] = state
		if state == probe.Unknown {
			// Neither healthy nor down: the unit stays as it is, and so does all that the node knows about it.
			allHealthy = false
			unwell++
			blind = append(blind, u.Name)
			c.handleUnknown(u.Name, probeErr, unitHealthy)
			continue
		}
		delete(c.blind, u.Name)
		c.lastHealth[u.Name] = healthy
		unitHealthy[u.Name] = healthy

		if healthy {
			if c.missed[u.Name] > 0 && c.baseline != nil {
				c.baseline.RecordTransientRecovery(u.Name, time.Now().UTC())
			}
			delete(c.missed, u.Name)
			c.handleHealthy(ctx, u)
			continue
		}
		allHealthy = false
		unwell++
		switch state {
		case "active", "activating", "deactivating", "reloading":
			// A busy service can miss a probe, and somebody may just be restarting it. One that has stopped is neither.
			limit := u.ProbeFailures
			if c.baseline != nil {
				limit, _ = c.baseline.EffectiveProbeFailures(u.Name, limit)
			}
			if c.missed[u.Name]++; c.missed[u.Name] < limit {
				c.logLocal("probe_missed", u.Name, fmt.Sprintf("%d of %d: state=%s %v", c.missed[u.Name], limit, state, probeErr))
				continue
			}
		}
		delete(c.missed, u.Name) // after a restart it gets the same patience again
		c.handleUnhealthy(ctx, u, state, probeErr, paused, safeIsland, pauseReason)
		if ctx.Err() != nil {
			return
		}
	}

	c.mu.Lock()
	c.unitStates = stateSnapshot
	c.mu.Unlock()

	c.metrics.SetStatus(c.nc.Connected(), paused && !safeIsland, safeIsland, unitHealthy)
	if now := time.Now(); c.care.Due(now) {
		sit := selfcare.Situation{Host: c.cfg.Host}
		if paused {
			sit.Holds = append(sit.Holds, "paused: "+pauseReason)
		}
		if !allHealthy {
			sit.Sick = true
			if len(blind) > 0 {
				sit.Holds = append(sit.Holds, "state not known: "+strings.Join(blind, ", "))
			}
			if len(blind) < unwell {
				sit.Holds = append(sit.Holds, "own service unhealthy")
			}
		}
		apps := c.askApps(ctx)
		if ctx.Err() != nil {
			return
		}
		c.apps = apps
		for i, err := range c.apps {
			if err != nil {
				sit.Sick = true
				sit.Holds = append(sit.Holds, fmt.Sprintf("app %s does not answer: %v", c.cfg.Apps[i].Name, err))
			}
		}
		if c.care.NeedsPeers() {
			sit.Peers, sit.PeerErr = c.nc.ListHeartbeats()
		}
		if c.care.NeedsFailed() {
			sit.Failed, sit.Blind = c.beyondUnits(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		c.care.Tick(sit, now)
		if c.nc.Gate().Allow(executor.OpRestartHost, "host") && c.care.RestartNow(sit, now) {
			go c.restartHost(ctx)
		}
		if c.nc.Gate().Allow(executor.OpUpdatePackages, executor.UpdateUnit) && c.care.Begin(sit, now) {
			go c.update(ctx)
		}
	}
	if c.undo != nil && c.nc.Connected() {
		c.undo.report(c.care, time.Now())
	}
	if now := time.Now(); c.discover != nil && c.discover.Due(now) {
		var peers []protocol.Heartbeat
		if c.nc.Connected() {
			peers, _ = c.nc.ListHeartbeats()
		}
		if ctx.Err() != nil {
			return
		}
		_, _ = c.discover.Scan(ctx, peers, now)
	}
	if now := time.Now(); c.nc.Connected() && !safeIsland && allHealthy && now.Sub(c.watchdogLastCheck) >= 30*time.Second {
		c.watchdogLastCheck = now
		if peers, err := c.nc.ListHeartbeats(); err == nil {
			roster := c.updatePeerRoster(peers, now.UTC())
			stale := max(45*time.Second, 3*time.Duration(c.cfg.PollIntervalSec)*time.Second)
			for _, ev := range c.evaluatePeerWatchdogs(roster, now.UTC(), allHealthy, stale) {
				c.audit(ev)
			}
		}
	}
	if now := time.Now(); c.runway != nil && c.runway.Due(now) {
		if ctx.Err() != nil {
			return
		}
		_, _ = c.runway.Sample(ctx, now)
		c.maybeRunwayAct(ctx, now, paused, safeIsland)
	}
	role := c.nc.Gate().Role()
	_ = c.metrics.Flush(c.nc.Gate().Metrics() + c.care.Metrics(role) + c.discover.Metrics(role) + c.baseline.Metrics(role) + c.runway.Metrics(role) + c.runwayActMetrics(role) + c.breaker.Metrics(role, time.Now()) + c.budget.Metrics(role) + mesh.ControlMetrics(role, c.nc.ControlUsable()) +
		c.appMetrics() + c.files.Metrics(role, time.Now()) + envelope.Metrics(c.guard) + redact.Default.Metrics(role))

	if c.nc.Connected() {
		_ = c.nc.PublishHeartbeat(protocol.Heartbeat{
			Host:       c.cfg.Host,
			Hypervisor: c.cfg.Hypervisor,
			Healthy:    allHealthy,
			SafeIsland: safeIsland,
			Paused:     paused && !safeIsland,
			Units:      stateSnapshot,
			Care:       c.care.Care(),
			Discovery:  c.discover.Discovery(),
		})
	}
}

// handleUnknown reports a unit whose state could not be read. One look can fail for many reasons, so the metric keeps its
// last value at first.
func (c *Node) handleUnknown(unit string, err error, unitHealthy map[string]bool) {
	c.blind[unit]++
	n := c.blind[unit]
	c.metrics.IncAction(unit, "state_unknown")
	if last, known := c.lastHealth[unit]; known || n >= blindLooks {
		unitHealthy[unit] = last && n < blindLooks
	}
	detail := fmt.Sprintf("%d looks in a row: %v", n, err)
	if n == blindLooks {
		c.audit(protocol.AuditEvent{Event: "state_unknown", Unit: unit, Result: "error", Detail: detail})
	} else if n < blindLooks {
		c.logLocal("state_unknown", unit, detail)
	}
}

func (c *Node) handleHealthy(ctx context.Context, u UnitConfig) {
	c.mu.Lock()
	incID, hadIncident := c.activeIncidents[u.Name]
	delete(c.activeIncidents, u.Name)
	delete(c.inhibitedNow, u.Name)
	delete(c.refused, u.Name)
	delete(c.skipped, u.Name)
	var verifyWatch *durabilityWatch
	if w, ok := c.pendingDurability[u.Name]; ok && time.Now().UTC().After(w.VerifyAt) {
		verifyWatch = w
	}
	c.mu.Unlock()

	if sug := c.proven(u.Name); sug != nil {
		c.recordCure(ctx, u, sug.incident, sug.detail, sug.errorSig, sug.changedFiles, sug.diffSummary, sug.result)
	}
	if c.baseline != nil {
		c.baseline.RecordHealthy(u.Name, time.Now().UTC())
	}
	if verifyWatch != nil && c.mem != nil {
		now := time.Now().UTC()
		expired := now.Sub(verifyWatch.StartedAt) > maxDurabilityAge
		if err := c.mem.UpdateStatus(ctx, verifyWatch.AntibodyID, "cured", "verified", &now); err != nil {
			log.Printf("rhizod memory: verify antibody %s failed: %v", verifyWatch.AntibodyID, err)
			if expired {
				c.mu.Lock()
				if c.pendingDurability[u.Name] == verifyWatch {
					delete(c.pendingDurability, u.Name)
					c.saveDurabilityLocked()
				}
				c.mu.Unlock()
			}
		} else {
			c.mu.Lock()
			if c.pendingDurability[u.Name] == verifyWatch {
				delete(c.pendingDurability, u.Name)
				c.saveDurabilityLocked()
			}
			c.mu.Unlock()
			c.audit(protocol.AuditEvent{
				Event:      "antibody_verified",
				IncidentID: verifyWatch.IncidentID,
				Unit:       u.Name,
				Action:     "memory",
				Result:     "verified",
				Detail:     fmt.Sprintf("antibody=%s status=verified held_sec=%d", verifyWatch.AntibodyID, int(now.Sub(verifyWatch.StartedAt).Seconds())),
			})
			if c.opik != nil {
				c.opik.CreateSpan(ctx, opik.Span{
					TraceID:   verifyWatch.IncidentID,
					Name:      "antibody_durability_verify",
					Type:      "general",
					StartTime: now,
					EndTime:   &now,
					Input:     map[string]any{"antibody_id": verifyWatch.AntibodyID, "unit": u.Name},
					Output:    map[string]any{"status": "verified", "outcome": "cured"},
				})
			}
		}
	}

	if hadIncident && c.nc.Connected() && c.nc.Gate().Allow("inhibit", u.Name) {
		for _, dep := range u.Provides {
			_ = c.nc.ClearInhibit(dep, c.cfg.Host, incID)
			_ = c.nc.PublishRecovered(protocol.Recovered{
				IncidentID: incID,
				Upstream:   dep,
				OwnerHost:  c.cfg.Host,
			})
		}
		c.audit(protocol.AuditEvent{
			Event:      "recovered",
			IncidentID: incID,
			Unit:       u.Name,
			Result:     "ok",
		})
	}
}

func (c *Node) handleUnhealthy(ctx context.Context, u UnitConfig, state string, probeErr error, paused, safeIsland bool, pauseReason string) {
	detail := fmt.Sprintf("state=%s", state)
	if probeErr != nil {
		detail = fmt.Sprintf("state=%s probe_err=%s", state, probeErr.Error())
	}

	if safeIsland {
		c.logLocal("safe_island_skip", u.Name, detail+" reason="+pauseReason)
		c.metrics.IncAction(u.Name, "safe_island_skip")
		return
	}
	if paused {
		c.audit(protocol.AuditEvent{Event: "paused_skip", Unit: u.Name, Result: "skipped", Detail: pauseReason})
		c.metrics.IncAction(u.Name, "paused_skip")
		return
	}

	c.mu.Lock()
	incID, exists := c.activeIncidents[u.Name]
	if !exists {
		incID = protocol.NewIncidentID()
		c.activeIncidents[u.Name] = incID
	}
	var relapseWatch *durabilityWatch
	if w, ok := c.pendingDurability[u.Name]; ok {
		relapseWatch = w
	}
	c.mu.Unlock()

	if relapseWatch != nil && c.mem != nil {
		now := time.Now().UTC()
		expired := now.Sub(relapseWatch.StartedAt) > maxDurabilityAge
		if err := c.mem.UpdateStatus(ctx, relapseWatch.AntibodyID, "failed_attempt", "relapsed", nil); err != nil {
			log.Printf("rhizod memory: relapse antibody %s failed: %v", relapseWatch.AntibodyID, err)
			if expired {
				c.mu.Lock()
				if c.pendingDurability[u.Name] == relapseWatch {
					delete(c.pendingDurability, u.Name)
					c.saveDurabilityLocked()
				}
				c.mu.Unlock()
			}
		} else {
			c.mu.Lock()
			if c.pendingDurability[u.Name] == relapseWatch {
				delete(c.pendingDurability, u.Name)
				c.saveDurabilityLocked()
			}
			c.mu.Unlock()
			c.audit(protocol.AuditEvent{
				Event:      "antibody_relapsed",
				IncidentID: relapseWatch.IncidentID,
				Unit:       u.Name,
				Action:     "memory",
				Result:     "relapsed",
				Detail:     fmt.Sprintf("antibody=%s status=relapsed after_sec=%d", relapseWatch.AntibodyID, int(now.Sub(relapseWatch.StartedAt).Seconds())),
			})
			if c.opik != nil {
				c.opik.CreateSpan(ctx, opik.Span{
					TraceID:   relapseWatch.IncidentID,
					Name:      "antibody_durability_verify",
					Type:      "guardrail",
					StartTime: now,
					EndTime:   &now,
					Input:     map[string]any{"antibody_id": relapseWatch.AntibodyID, "unit": u.Name},
					Output:    map[string]any{"status": "relapsed", "outcome": "failed_attempt"},
				})
			}
		}
	}

	if u.Observe || !c.nc.Gate().Allow("restart", u.Name) {
		if c.nc.Gate().Mode() == authority.Shadow {
			eligible, reason := c.reflex.Allow(u.Name)
			c.logLocal("shadow_restart", u.Name, fmt.Sprintf("eligible=%t reason=%s", eligible, reason))
		}
		if !exists {
			_ = c.nc.PublishSymptom(protocol.Symptom{IncidentID: incID, Host: c.cfg.Host, Observer: c.cfg.Host, Unit: u.Name, State: state, Code: "unhealthy", Timestamp: time.Now().UTC()})
		}
		return
	}
	// Observe same-hypervisor correlated multi-guest anomalies (Pillar 4).
	if c.nc.Connected() && c.cfg.Hypervisor != "" {
		if peers, perr := c.nc.ListHeartbeats(); perr == nil {
			if rep, ok := fleet.DetectCorrelatedAnomaly(c.cfg.Host, c.cfg.Hypervisor, peers, time.Now().UTC(), 3); ok {
				c.logLocal("correlated_anomaly", u.Name, fmt.Sprintf("hypervisor=%s affected=%s", rep.Hypervisor, strings.Join(rep.Affected, ",")))
			}
		}
	}

	// Publish Inhibit immediately for any upstream endpoints this unit provides
	// so downstream nodes stand down even while we run our own T1/T2 recovery.
	for _, dep := range u.Provides {
		_ = c.nc.SetInhibit(protocol.Inhibit{
			IncidentID: incID,
			Upstream:   dep,
			OwnerHost:  c.cfg.Host,
			Reason:     fmt.Sprintf("%s unhealthy (%s)", u.Name, state),
			TTLSeconds: c.cfg.InhibitTTLSec,
		})
	}

	// 5-second Lateral Inhibition Lookaround for any upstream dependency (unit + inventory).
	deps := c.effectiveDepends(u)
	if len(deps) > 0 {
		if inh, found := c.lookaroundInhibit(ctx, deps); found {
			c.mu.Lock()
			c.inhibitedNow[u.Name] = true
			if inh.IncidentID != "" {
				c.activeIncidents[u.Name] = inh.IncidentID
			}
			c.mu.Unlock()
			c.excused(u.Name)
			c.metrics.IncInhibited(u.Name, inh.Upstream)
			c.audit(protocol.AuditEvent{
				Event:      "inhibited",
				IncidentID: inh.IncidentID,
				Unit:       u.Name,
				Action:     "stand_down",
				Result:     "inhibited",
				Detail:     fmt.Sprintf("upstream=%s owner=%s", inh.Upstream, inh.OwnerHost),
			})
			if c.opik != nil {
				now := time.Now().UTC()
				c.opik.CreateSpan(ctx, opik.Span{
					TraceID:   inh.IncidentID,
					Name:      fmt.Sprintf("%s:inhibited:%s", c.cfg.Host, u.Name),
					Type:      "guardrail",
					StartTime: now,
					EndTime:   &now,
					Input:     map[string]any{"host": c.cfg.Host, "unit": u.Name, "depends_on": u.DependsOn},
					Output:    map[string]any{"action": "stand_down", "upstream": inh.Upstream, "owner": inh.OwnerHost},
				})
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		// Its owner says nothing if its node or its whole host is down. A restart here would cure nothing either way.
		if dep, err := c.unreachable(ctx, u.DependsOn); ctx.Err() != nil {
			return
		} else if err != nil {
			c.mu.Lock()
			known := c.inhibitedNow[u.Name]
			c.inhibitedNow[u.Name] = true
			c.mu.Unlock()
			c.excused(u.Name)
			c.metrics.IncInhibited(u.Name, dep)
			if !known {
				c.audit(protocol.AuditEvent{
					Event:      "inhibited",
					IncidentID: incID,
					Unit:       u.Name,
					Action:     "stand_down",
					Result:     "inhibited",
					Detail:     fmt.Sprintf("upstream=%s does not answer: %v", dep, err),
				})
			}
			return
		}
		// Looking around took seconds. The unit may have been unhealthy only because its upstream was, and that is back.
		if now, healthy, _ := c.look(ctx, u); healthy || now == probe.Unknown {
			return // the next tick closes the incident, or looks again
		}
	}

	if !exists && c.opik != nil {
		c.opik.CreateTrace(ctx, opik.Trace{
			ID:        incID,
			Name:      fmt.Sprintf("%s:%s", c.cfg.Host, u.Name),
			StartTime: time.Now().UTC(),
			Input:     map[string]any{"host": c.cfg.Host, "hypervisor": c.cfg.Hypervisor, "unit": u.Name, "state": state, "detail": detail},
			Tags:      []string{c.cfg.Host, c.cfg.Hypervisor, u.Name},
		})
	}

	c.failing(ctx, u.Name)
	if ctx.Err() != nil {
		return
	}

	// Signed, time-bounded maintenance exceptions (P2 / T08). Never suppresses observation or security visibility.
	if c.maintenance != nil && c.maintenance.IsSuppressed(c.cfg.Host, u.Name, "restart_unit", time.Now().UTC()) {
		c.excused(u.Name)
		c.audit(protocol.AuditEvent{
			Event:      "maintenance_suppressed",
			IncidentID: incID,
			Unit:       u.Name,
			Action:     "stand_down",
			Result:     "suppressed",
			Detail:     "active signed maintenance exception for restart_unit",
		})
		return
	}

	// Respect per-unit cooldown / hourly rate limit.
	if c.baseline != nil {
		c.baseline.RecordFailure(u.Name, time.Now().UTC())
		if sc, scReason := c.baseline.ShouldShortCircuitT2(u.Name); sc && c.brain != nil && c.brain.Allow(u.Name) {
			c.audit(protocol.AuditEvent{
				Event:      "t2_short_circuit",
				IncidentID: incID,
				Unit:       u.Name,
				Action:     "pi",
				Result:     "escalated",
				Detail:     scReason,
			})
			c.runBrainEscalation(ctx, u, incID, detail+"; "+scReason)
			return
		}
	}
	t1Start := time.Now().UTC()
	restart, why := c.reflex.Allow(u.Name)
	var err error
	if restart {
		// Deterministic T1 reflex (0 LLM tokens). The executor takes the lease of the host and checks everything again.
		limit := u.startLimit()
		if c.baseline != nil {
			baseSec := u.StartLimitSec
			if baseSec <= 0 {
				baseSec = startLimit
			}
			limit, _ = c.baseline.EffectiveStartLimit(u.Name, baseSec)
		}
		err = c.reflex.RestartAndVerify(ctx, u.Name, incID, u.ProbeURL, limit, false)
		if ctx.Err() != nil {
			return // nobody waits for the unit any more. The journal of the executor has the restart
		}
		if errors.Is(err, remedy.ErrNotKnown) {
			c.logLocal("state_unknown", u.Name, err.Error())
			return // neither cured nor failed. The next looks tell
		}
		var no *executor.Denied
		if errors.As(err, &no) && no.Reason == executor.DeniedBudget {
			restart, why = false, no.Detail
		} else if no != nil || errors.Is(err, executor.ErrNoAnswer) {
			c.reportRefusal(u.Name, incID, err)
			return // not a failed restart, so nothing for a repair session
		}
	}
	// Even while T1 is cooling down, allow T2 brain escalation if enabled and eligible.
	if !restart {
		if c.brain == nil || !c.brain.Allow(u.Name) {
			c.audit(protocol.AuditEvent{
				Event:      "reflex_rate_limited",
				IncidentID: incID,
				Unit:       u.Name,
				Result:     "skipped",
				Detail:     why,
			})
			return
		}
		c.runBrainEscalation(ctx, u, incID, detail)
		return
	}
	t1End := time.Now().UTC()
	if c.baseline != nil {
		c.baseline.RecordRestart(u.Name, t1End.Sub(t1Start), err == nil, t1End)
	}
	if c.opik != nil {
		out := map[string]any{"result": "ok"}
		if err != nil {
			out = map[string]any{"result": "failed", "error": err.Error()}
		}
		c.opik.CreateSpan(ctx, opik.Span{
			TraceID:   incID,
			Name:      fmt.Sprintf("%s:t1_reflex:%s", c.cfg.Host, u.Name),
			Type:      "general",
			StartTime: t1Start,
			EndTime:   &t1End,
			Input:     map[string]any{"unit": u.Name, "action": "systemctl_restart"},
			Output:    out,
		})
	}
	if err == nil {
		c.metrics.IncAction(u.Name, "ok")
		c.audit(protocol.AuditEvent{
			Event:      "reflex_ok",
			IncidentID: incID,
			Unit:       u.Name,
			Action:     "systemctl_restart",
			Result:     "ok",
			Detail:     detail,
		})
		for _, dep := range u.Provides {
			_ = c.nc.ClearInhibit(dep, c.cfg.Host, incID)
			_ = c.nc.PublishRecovered(protocol.Recovered{
				IncidentID: incID,
				Upstream:   dep,
				OwnerHost:  c.cfg.Host,
			})
		}
		c.mu.Lock()
		delete(c.activeIncidents, u.Name)
		c.mu.Unlock()
		return
	}

	// T1 failed: keep Inhibit active for InhibitTTLSec and signal T2 escalation.
	c.metrics.IncAction(u.Name, "failed")
	for _, dep := range u.Provides {
		_ = c.nc.SetInhibit(protocol.Inhibit{
			IncidentID: incID,
			Upstream:   dep,
			OwnerHost:  c.cfg.Host,
			Reason:     fmt.Sprintf("%s T1 reflex failed", u.Name),
			TTLSeconds: c.cfg.InhibitTTLSec,
		})
	}
	c.audit(protocol.AuditEvent{
		Event:      "t2_escalation_needed",
		IncidentID: incID,
		Unit:       u.Name,
		Action:     "systemctl_restart",
		Result:     "failed",
		Detail:     err.Error(),
	})

	if c.brain != nil {
		c.runBrainEscalation(ctx, u, incID, err.Error())
	}
}

// reportRefusal tells why the unit was not restarted. What stays the same for long is told once.
func (c *Node) reportRefusal(unit, incID string, err error) {
	event, once := "executor_unavailable", true
	var no *executor.Denied
	if errors.As(err, &no) {
		switch no.Reason {
		case executor.DeniedPaused:
			event, once = "paused_skip", false
		case executor.DeniedLease:
			event, once = "lease_busy", false
		case executor.DeniedUnsettled:
			event, once = "work_unsettled", false
		default:
			event = "restart_refused"
		}
	}
	c.metrics.IncAction(unit, event)
	c.mu.Lock()
	known := c.refused[unit] == err.Error()
	c.refused[unit] = err.Error()
	c.mu.Unlock()
	if once && known {
		return
	}
	c.audit(protocol.AuditEvent{Event: event, IncidentID: incID, Unit: unit, Action: "systemctl_restart", Result: "skipped", Detail: err.Error()})
}

// reportNoSession tells that the budget did not let a repair session start. Each reason is told once until the unit is
// healthy: a cooldown and the reason behind it can take turns.
func (c *Node) reportNoSession(unit, incID string, why error) {
	event, result := "t2_skipped", "skipped"
	if errors.Is(why, budget.ErrUncounted) {
		event, result = "t2_failed", "error"
	}
	c.metrics.IncAction(unit, event)
	c.mu.Lock()
	known := slices.Contains(c.skipped[unit], why.Error())
	if !known {
		c.skipped[unit] = append(c.skipped[unit], why.Error())
	}
	c.mu.Unlock()
	if !known {
		c.audit(protocol.AuditEvent{Event: event, IncidentID: incID, Unit: unit, Action: "pi", Result: result, Detail: why.Error()})
	}
}

func (c *Node) runBrainEscalation(ctx context.Context, u UnitConfig, incID, detail string) {
	if !c.nc.Gate().Allow("investigate", u.Name) {
		return
	}

	if err := c.brain.Check(u.Name); err != nil {
		c.reportNoSession(u.Name, incID, err)
		return
	}
	c.mu.Lock()
	sug := c.suggested[u.Name]
	early := sug != nil && sug.wait() > 0
	refusal := sug.refusal()
	c.mu.Unlock()
	if early {
		return // the last suggestion is still being reviewed, or was refused a moment ago
	}
	if err := c.nc.MayAct(ctx, "investigate", u.Name, c.cfg.Host); err != nil {
		log.Printf("rhizod host=%s unit=%s: %v", c.cfg.Host, u.Name, err)
		return
	}
	// The session only reads copies, so it needs no lease. A pause breaks it off all the same.
	session, endSession := c.nc.UntilPaused(ctx, c.cfg.Host)
	defer endSession()

	// Keep inhibit beacons refreshed while the T2 Pi session executes.
	stopRefresh, refreshed := make(chan struct{}), make(chan struct{})
	if len(u.Provides) == 0 {
		close(refreshed)
	} else {
		go func() {
			defer close(refreshed)
			tk := time.NewTicker(30 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-stopRefresh:
					return
				case <-ctx.Done():
					return
				case <-tk.C:
					for _, dep := range u.Provides {
						_ = c.nc.SetInhibit(protocol.Inhibit{
							IncidentID: incID,
							Upstream:   dep,
							OwnerHost:  c.cfg.Host,
							Reason:     fmt.Sprintf("%s T2 investigation active", u.Name),
							TTLSeconds: c.cfg.InhibitTTLSec,
						})
					}
				}
			}
		}()
	}
	// A refresh that is still on its way would set the inhibition again after it was cleared.
	endRefresh := sync.OnceFunc(func() { close(stopRefresh); <-refreshed })
	defer endRefresh()

	inc := c.incident(session, u, incID, detail)
	inc.Notes = refusal
	res, berr := c.brain.Investigate(session, inc)
	if session.Err() != nil && ctx.Err() == nil {
		berr = context.Cause(session)
	}
	endSession()
	endRefresh()
	if res.Verdict == "SKIPPED" {
		c.reportNoSession(u.Name, incID, errors.New(res.Summary))
		return
	}
	if errors.Is(berr, budget.ErrUncounted) {
		c.reportNoSession(u.Name, incID, berr)
		return
	}
	if berr != nil {
		c.audit(protocol.AuditEvent{
			Event:      "t2_failed",
			IncidentID: incID,
			Unit:       u.Name,
			Action:     "pi",
			Result:     "error",
			Detail:     berr.Error(),
		})
		return
	}

	state, healthy, lookErr := c.look(ctx, u)
	if ctx.Err() != nil {
		return
	}
	cured := false
	switch {
	case healthy: // on its own, or because of somebody else
	case state == probe.Unknown:
		c.logLocal("state_unknown", u.Name, fmt.Sprintf("verdict %s not used: %v", res.Verdict, lookErr))
		return // it may be well by now
	case res.Verdict == "RESTART":
		err := c.reflex.RestartAndVerify(ctx, u.Name, incID, u.ProbeURL, u.startLimit(), true)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, remedy.ErrNotKnown) {
			c.logLocal("state_unknown", u.Name, err.Error())
			return
		}
		var no *executor.Denied
		if errors.As(err, &no) || errors.Is(err, executor.ErrNoAnswer) {
			c.reportRefusal(u.Name, incID, err)
			return // the suggestion was not tried
		}
		healthy, cured = err == nil, err == nil
	case res.Verdict == "CHANGE":
		if c.propose(ctx, u, incID, detail, inc.ErrorSig, res) {
			return // the incident stays open until the change has arrived
		}
	}
	if healthy {
		if cured {
			c.recordCure(ctx, u, incID, detail, inc.ErrorSig, nil, "", res)
		} else {
			c.metrics.IncAction(u.Name, "recovered_external")
			c.audit(protocol.AuditEvent{
				Event:      "t2_recovered_external",
				IncidentID: incID,
				Unit:       u.Name,
				Action:     "pi",
				Result:     res.Verdict,
				Detail:     fmt.Sprintf("verdict=%s (antibody skipped) stages=%d cost=%.4f", res.Verdict, len(res.Stages), res.CostUSD),
			})
		}
		for _, dep := range u.Provides {
			_ = c.nc.ClearInhibit(dep, c.cfg.Host, incID)
			_ = c.nc.PublishRecovered(protocol.Recovered{
				IncidentID: incID,
				Upstream:   dep,
				OwnerHost:  c.cfg.Host,
			})
		}
		c.mu.Lock()
		delete(c.activeIncidents, u.Name)
		c.mu.Unlock()
		return
	}
	c.metrics.IncAction(u.Name, "t2_failed")
	if c.mem != nil {
		errSig := inc.ErrorSig
		if errSig == "" {
			errSig = detail
		}
		fix := res.FixSummary
		if fix == "" {
			fix = res.Summary
		}
		modelName := ""
		if len(res.Stages) > 0 {
			modelName = res.Stages[len(res.Stages)-1].Model
		}
		_ = c.mem.Store(ctx, memory.Antibody{
			SchemaVersion: memory.CurrentSchemaVersion,
			Source:        memory.SourceEpisodic,
			IncidentID:    incID,
			Host:          c.cfg.Host,
			Unit:          u.Name,
			ErrorSig:      errSig,
			RootCause:     res.RootCause,
			FixSummary:    fix,
			Verdict:       res.Verdict,
			RecalledIDs:   res.RecalledIDs,
			Outcome:       "failed_attempt",
			Model:         modelName,
		})
	}
	c.audit(protocol.AuditEvent{
		Event:      "t2_failed",
		IncidentID: incID,
		Unit:       u.Name,
		Action:     "pi",
		Result:     res.Verdict,
		Detail:     fmt.Sprintf("stages=%d cost=%.4f summary=%s", len(res.Stages), res.CostUSD, res.Summary),
	})
}

func (c *Node) lookaroundInhibit(ctx context.Context, deps []string) (*protocol.Inhibit, bool) {
	deadline := time.Now().Add(time.Duration(c.cfg.LookaroundSec) * time.Second)
	for {
		for _, dep := range deps {
			if inh, ok, err := c.nc.ActiveInhibit(dep); err == nil && ok {
				return inh, true
			}
		}
		if time.Now().After(deadline) {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// unreachable gives the first of deps that this node can probe and that does not answer.
func (c *Node) unreachable(ctx context.Context, deps []string) (string, error) {
	for _, d := range c.cfg.Dependencies {
		if slices.Contains(deps, d.Name) {
			if _, err := c.probeFn(ctx, d.ProbeURL, 3*time.Second); err != nil {
				return d.Name, err
			}
		}
	}
	return "", nil
}

// look tells how a unit is right now. The state is probe.Unknown if it cannot be read, and err says why.
func (c *Node) look(ctx context.Context, u UnitConfig) (state string, healthy bool, probeErr error) {
	state, err := c.sys.IsActive(ctx, u.Name)
	if err != nil || state == "" || state == probe.Unknown {
		return probe.Unknown, false, err
	}
	if state == "active" && u.ProbeURL != "" {
		probeStart := time.Now()
		if u.ProbeExpectBody != "" || u.ProbeMaxLatencyMs > 0 {
			_, probeErr = probe.ProbeHTTPExpect(ctx, u.ProbeURL, 3*time.Second, u.ProbeExpectBody, u.ProbeMaxLatencyMs)
		} else {
			_, probeErr = c.probeFn(ctx, u.ProbeURL, 3*time.Second)
		}
		if probeErr == nil && c.baseline != nil {
			c.baseline.ObserveProbe(u.Name, time.Since(probeStart), true, probeStart)
		}
	}
	return state, state == "active" && probeErr == nil, probeErr
}

func (c *Node) audit(ev protocol.AuditEvent) {
	ev.Host = c.cfg.Host
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	c.logLocal(ev.Event, ev.Unit, ev.Detail)
	_ = c.nc.PublishAudit(ev)
}

func (c *Node) logLocal(event, unit, detail string) {
	log.Printf("rhizod host=%s event=%s unit=%s detail=%q", c.cfg.Host, event, unit, detail)
}
