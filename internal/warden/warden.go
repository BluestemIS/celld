package warden

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/BluestemIS/rhizod/internal/selfcare"
	"github.com/nats-io/nats.go"
)

// OCIAppConfig configures external monitoring (and optional restart) for an Incus OCI container.
type OCIAppConfig struct {
	Name        string `yaml:"name"`
	ObserveOnly *bool  `yaml:"observe_only,omitempty"` // defaults to true when omitted
	ProbeURL    string `yaml:"probe_url,omitempty"`
	CooldownSec int    `yaml:"cooldown_sec,omitempty"`
	MaxPerHour  int    `yaml:"max_per_hour,omitempty"`
}

func (a OCIAppConfig) isObserveOnly() bool {
	if a.ObserveOnly == nil {
		return true
	}
	return *a.ObserveOnly
}

// Config configures a Hypervisor Warden daemon.
type Config struct {
	Host              string            `yaml:"host"`
	NATS              mesh.Config       `yaml:"nats"`
	Opik              opik.Config       `yaml:"opik"`
	KeyFile           string            `yaml:"key_file"`
	TrustedKeysFile   string            `yaml:"trusted_keys_file"`
	MetricsFile       string            `yaml:"metrics_file"`
	SeenFile          string            `yaml:"seen_file"`   // messages already used
	BudgetFile        string            `yaml:"budget_file"` // app restarts so far
	PollIntervalSec   int               `yaml:"poll_interval_sec"`
	SnapshotKeepDays  int               `yaml:"snapshot_keep_days"`
	MinRollbackSec    int               `yaml:"min_rollback_sec"`
	MaxRollbackSec    int               `yaml:"max_rollback_sec"`
	RestoreGraceSec   int               `yaml:"restore_grace_sec"`         // how long after the deadline a rollback may still begin
	ConfirmSec        int               `yaml:"confirm_sec"`               // for the heartbeat that confirms the end
	RollbackAllowlist []string          `yaml:"rollback_allowlist"`        // guests that may lose their latest data
	RecoveryProbes    map[string]string `yaml:"recovery_probes,omitempty"` // guest -> external HTTP(S) URL checked before closing Confirming
	OCIApps           []OCIAppConfig    `yaml:"oci_apps"`
	ReplicaPrefix     string            `yaml:"replica_prefix"`
	BackupUnit        string            `yaml:"backup_unit"` // copies the guests: no snapshot, rollback or restart while it runs. Empty: none
	SelfCare          selfcare.Config   `yaml:"self_care,omitempty"`
	OwnUpdate         *OwnUpdate        `yaml:"own_update,omitempty"` // without it the Warden only plans, as before (host.go)
}

func (c *Config) applyDefaults() {
	if c.SeenFile == "" {
		c.SeenFile = "/var/lib/rhizod/seen-warden.log"
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 10
	}
	if c.SnapshotKeepDays <= 0 {
		c.SnapshotKeepDays = 7
	}
	if c.MinRollbackSec <= 0 {
		c.MinRollbackSec = 15
	}
	if c.MaxRollbackSec <= 0 {
		c.MaxRollbackSec = 1800
	}
	if c.RestoreGraceSec <= 0 {
		c.RestoreGraceSec = 600
	}
	if c.ConfirmSec <= 0 {
		c.ConfirmSec = 300
	}
	if c.ReplicaPrefix == "" {
		c.ReplicaPrefix = "backup-"
	}
	for i := range c.OCIApps {
		if c.OCIApps[i].CooldownSec <= 0 {
			c.OCIApps[i].CooldownSec = 300
		}
		if c.OCIApps[i].MaxPerHour <= 0 {
			c.OCIApps[i].MaxPerHour = 3
		}
	}
}

// Warden monitors Incus OCI containers, backup replicas, and ZFS pool health on a hypervisor,
// and mediates signed ZFS SnapshotGrant requests with autonomous rollback timers.
type Warden struct {
	cfg       Config
	nc        *mesh.Client
	oc        *opik.Client
	runner    IncusRunner
	sign      *envelope.Signer
	guard     *envelope.Guard
	allowlist map[string]bool

	care            *selfcare.Keeper
	own             *own       // nil without own_update
	metricsMu       sync.Mutex // serialize snapshots and writes to the same textfile
	mu              sync.Mutex
	dir             string // with the recoveries. The files are the truth, nothing is kept here
	uptime          func() (boot string, up time.Duration, err error)
	brokers         map[string]bool // hosts of brokers
	probe           func(ctx context.Context, rawURL string) error
	timers          map[string]*time.Timer // guest -> next look at its recovery
	busy            map[string]bool        // guests that a goroutine works on
	work            sync.WaitGroup         // those goroutines
	doubt           map[string]string      // guest -> request with a report that could not be written down
	subscribed      bool
	listening       bool // without a break since listenFrom
	listenFrom      time.Duration
	reconnects      uint64
	budget          *budget.Ledger
	leases          *lease.Manager
	rollbackWait    time.Duration // for other work on the guest, before a rollback goes over it
	ociRunning      map[string]bool
	ociHealthy      map[string]bool
	replicaRunning  map[string]bool
	recoveryProbeOK map[string]bool
	recoveryProbeAt map[string]time.Time
	zpoolHealthy    bool
	connected       bool
	paused          bool
	safeIsland      bool
	grants          map[string]uint64 // approved | denied
	rollbacks       map[string]uint64 // restored | failed | skipped
	shuttingDown    bool
}

var leaseTTL time.Duration // 0 is the default. Shorter in tests

// New loads signing material only for enforcing Wardens.
func New(cfg Config, nc *mesh.Client, oc *opik.Client, runner IncusRunner) (*Warden, error) {
	cfg.applyDefaults()
	if cfg.Host == "" {
		return nil, fmt.Errorf("warden host is required")
	}
	var sign *envelope.Signer
	var guard *envelope.Guard
	if nc.Gate().Mode() == authority.Enforce {
		priv, err := gitops.LoadPrivateKey(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load warden key %s: %w", cfg.KeyFile, err)
		}
		trust, err := gitops.LoadTrustStore(cfg.TrustedKeysFile)
		if err != nil {
			return nil, fmt.Errorf("load trusted keys %s: %w", cfg.TrustedKeysFile, err)
		}
		if guard, err = envelope.NewGuard("warden", cfg.SeenFile, trust); err != nil {
			return nil, fmt.Errorf("used messages: %w", err)
		}
		sign = envelope.NewSigner(cfg.Host, envelope.Warden, priv)
	}
	if runner == nil {
		runner = ExecIncus{gate: nc.Gate(), backup: cfg.BackupUnit}
	}
	allow := make(map[string]bool, len(cfg.RollbackAllowlist))
	for _, h := range cfg.RollbackAllowlist {
		allow[h] = true
	}
	for guest, rawURL := range cfg.RecoveryProbes {
		u, err := url.Parse(rawURL)
		if guest == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid recovery_probes entry for %q: %q", guest, rawURL)
		}
	}
	own, err := newOwn(&cfg, nc.Gate().Mode())
	if err != nil {
		return nil, err
	}
	return &Warden{
		own:          own,
		cfg:          cfg,
		nc:           nc,
		oc:           oc,
		runner:       runner,
		sign:         sign,
		guard:        guard,
		allowlist:    allow,
		dir:          lease.DirFor(cfg.BudgetFile),
		uptime:       readUptime,
		brokers:      brokerHosts(cfg.NATS.URL),
		timers:       make(map[string]*time.Timer),
		busy:         make(map[string]bool),
		doubt:        make(map[string]string),
		budget:       budget.Open(cfg.BudgetFile),
		rollbackWait: time.Minute,
		leases: lease.NewManager(nc, lease.Config{Owner: cfg.Host, Dir: lease.DirFor(cfg.BudgetFile), TTL: leaseTTL,
			Settled: func(ctx context.Context, work lease.Work) (string, error) {
				return settledWork(ctx, runner, lease.DirFor(cfg.BudgetFile), work)
			}}),
		ociRunning:      make(map[string]bool),
		ociHealthy:      make(map[string]bool),
		replicaRunning:  make(map[string]bool),
		recoveryProbeOK: make(map[string]bool),
		recoveryProbeAt: make(map[string]time.Time),
		grants:          make(map[string]uint64),
		rollbacks:       make(map[string]uint64),
		care: selfcare.New(cfg.SelfCare, func(ev protocol.AuditEvent) {
			log.Printf("rhizod warden: %s %s: %s", ev.Event, ev.Result, ev.Detail)
			_ = nc.PublishAudit(ev)
		}),
	}, nil
}

// Run subscribes to snapshot/verification subjects and polls hypervisor health until ctx is cancelled.
// Recoveries stay on disk when it ends, and the next Warden goes on with them. A rollback that has begun is finished first.
func (w *Warden) Run(ctx context.Context) error {
	if w.nc.Gate().Mode() == authority.Enforce {
		reqSub, err := w.nc.SubscribeAll(SnapshotRequestWildcard, func(m *nats.Msg) {
			go w.handleSnapshotRequest(ctx, m)
		})
		if err != nil {
			return fmt.Errorf("subscribe snapshot requests: %w", err)
		}
		defer func() { _ = reqSub.Unsubscribe() }()

		bvSub, err := w.nc.SubscribeAll(BootVerifiedWildcard, func(m *nats.Msg) {
			go w.handleBootVerified(ctx, m)
		})
		if err != nil {
			return fmt.Errorf("subscribe boot verified: %w", err)
		}
		defer func() { _ = bvSub.Unsubscribe() }()

		if w.nc.Conn().FlushTimeout(2*time.Second) == nil {
			w.mu.Lock()
			w.subscribed = true
			w.mu.Unlock()
			w.checkListening()
		}
	}
	log.Printf("rhizod warden running host=%s oci_apps=%d rollback_allowlist=%v",
		w.cfg.Host, len(w.cfg.OCIApps), w.cfg.RollbackAllowlist)

	go w.leases.Journal().Run(ctx.Done(), func(r journal.Record) error { return w.nc.PublishRecord(w.cfg.Host, r) })
	w.pollOnce(ctx)

	ticker := time.NewTicker(time.Duration(w.cfg.PollIntervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			w.shutdown()
			return nil
		case <-ticker.C:
			w.pollOnce(ctx)
		}
	}
}

// SetRollbackWait changes how long a rollback waits for other work on the guest (used in tests).
func (w *Warden) SetRollbackWait(d time.Duration) { w.rollbackWait = d }

func (w *Warden) shutdown() {
	w.mu.Lock()
	w.shuttingDown = true
	for _, t := range w.timers {
		t.Stop()
	}
	w.mu.Unlock()
	w.work.Wait()
	for _, r := range ListRecoveries(w.dir) {
		log.Printf("rhizod warden: open recovery on shutdown instance=%s request=%s state=%s", r.Instance, r.RequestID, r.State)
	}
}

func (w *Warden) pollOnce(ctx context.Context) {
	if w.nc.Gate().Mode() == authority.Disabled {
		return
	}

	connected := w.nc.Connected()
	paused, pauseReason, pauseErr := w.nc.IsPaused(ctx, w.cfg.Host)
	safeIsland := pauseErr != nil
	if w.nc.Gate().Mode() == authority.Enforce && !paused {
		w.leases.Reconcile(ctx, "warden.")
	}
	w.tendAll(ctx)

	zpoolOK, zpoolDetail := w.runner.ZPoolHealthy(ctx)
	instances, listErr := w.runner.ListInstances(ctx)
	byName := make(map[string]InstanceInfo, len(instances))
	if listErr != nil {
		log.Printf("rhizod warden: list instances failed: %v", listErr)
	} else {
		for _, inst := range instances {
			byName[inst.Name] = inst
		}
	}

	ociRun := make(map[string]bool, len(w.cfg.OCIApps))
	ociOK := make(map[string]bool, len(w.cfg.OCIApps))
	unitMap := make(map[string]string, len(w.cfg.OCIApps)+2)
	if zpoolOK {
		unitMap["zpool"] = "healthy"
	} else {
		unitMap["zpool"] = "degraded"
		if connected {
			_ = w.nc.PublishSymptom(protocol.Symptom{
				IncidentID: protocol.NewIncidentID(),
				Observer:   w.cfg.Host,
				Host:       w.cfg.Host,
				Unit:       "zpool",
				Dependency: "zpool:" + w.cfg.Host,
				State:      "degraded",
				Code:       zpoolDetail,
			})
		}
	}

	allOCIOK := true
	for _, app := range w.cfg.OCIApps {
		inst, exists := byName[app.Name]
		running := exists && inst.Status == "Running"
		healthy := running
		statusStr := "missing"
		if exists {
			statusStr = strings.ToLower(inst.Status)
		}
		if running && app.ProbeURL != "" {
			if code, err := probe.ProbeHTTP(ctx, app.ProbeURL, 3*time.Second); err != nil {
				healthy = false
				statusStr = fmt.Sprintf("probe_failed_%d", code)
			}
		}
		ociRun[app.Name] = running
		ociOK[app.Name] = healthy
		if healthy {
			unitMap["oci:"+app.Name] = "healthy"
			continue
		}
		allOCIOK = false
		unitMap["oci:"+app.Name] = statusStr

		incID := protocol.NewIncidentID()
		if connected {
			_ = w.nc.PublishSymptom(protocol.Symptom{
				IncidentID: incID,
				Observer:   w.cfg.Host,
				Host:       w.cfg.Host,
				Unit:       "incus:" + app.Name,
				Dependency: "oci:" + app.Name,
				State:      statusStr,
				Code:       "oci_unhealthy",
			})
		}

		if r, err := readRecovery(recoveryPath(w.dir, app.Name)); r != nil || err != nil {
			continue // it belongs to its recovery
		}
		if app.isObserveOnly() || paused || safeIsland || !connected {
			continue
		}
		w.tryRestartOCI(ctx, app, incID, statusStr, pauseReason)
	}

	repRun := make(map[string]bool)
	anyReplicaRunning := false
	if listErr == nil {
		for _, inst := range instances {
			if !strings.HasPrefix(inst.Name, w.cfg.ReplicaPrefix) {
				continue
			}
			isRun := inst.Status == "Running"
			repRun[inst.Name] = isRun
			if isRun {
				anyReplicaRunning = true
				unitMap["replica:"+inst.Name] = "running"
				if connected {
					_ = w.nc.PublishSymptom(protocol.Symptom{
						IncidentID: protocol.NewIncidentID(),
						Observer:   w.cfg.Host,
						Host:       w.cfg.Host,
						Unit:       "incus:" + inst.Name,
						Dependency: "replica:" + inst.Name,
						State:      "running",
						Code:       "replica_running",
					})
				}
			}
		}
	}

	w.mu.Lock()
	w.connected = connected
	w.paused = paused
	w.safeIsland = safeIsland
	w.zpoolHealthy = zpoolOK
	w.ociRunning = ociRun
	w.ociHealthy = ociOK
	w.replicaRunning = repRun
	w.mu.Unlock()

	recoveries := ListRecoveries(w.dir)
	armedCount, frozen := len(recoveries), 0
	for _, r := range recoveries {
		if r.State == Frozen {
			frozen++
			unitMap["recovery:"+r.Instance] = Frozen
		}
	}
	unitMap["armed_rollbacks"] = fmt.Sprintf("%d", armedCount)

	// Unhealthy also stops the updates of others that wait for this host.
	healthy := listErr == nil && zpoolOK && allOCIOK && !anyReplicaRunning && frozen == 0
	if now := time.Now(); w.care.Due(now) {
		sit := selfcare.Situation{Host: w.cfg.Host}
		if paused || safeIsland {
			sit.Holds = append(sit.Holds, "paused: "+pauseReason)
		}
		if !healthy {
			sit.Sick = true
			sit.Holds = append(sit.Holds, "hypervisor unhealthy")
		}
		if armedCount > 0 {
			sit.Holds = append(sit.Holds, "a guest rollback is armed")
		}
		if w.care.NeedsPeers() {
			sit.Peers, sit.PeerErr = w.nc.ListHeartbeats()
		}
		if w.own != nil {
			w.lookAtHost(ctx, &sit, now)
		}
		w.care.Tick(sit, now)
		if w.own != nil {
			w.changeHost(ctx, sit, now)
		}
	}
	if w.own != nil {
		healthy = healthy && w.own.well()
	}

	if connected {
		_ = w.nc.PublishHeartbeat(protocol.Heartbeat{
			Host:       w.cfg.Host,
			Hypervisor: w.cfg.Host,
			Healthy:    healthy,
			SafeIsland: safeIsland,
			Paused:     paused,
			Units:      unitMap,
			Care:       w.care.Care(),
			Machine:    w.machine(),
		})
	}
	if err := w.flushMetrics(); err != nil {
		log.Printf("rhizod warden: flush metrics failed: %v", err)
	}
}

func (w *Warden) tryRestartOCI(ctx context.Context, app OCIAppConfig, incID, state, _ string) {
	if app.isObserveOnly() {
		return
	}
	if !w.nc.Gate().Allow("restart_oci", app.Name) {
		if w.nc.Gate().Mode() == authority.Shadow {
			log.Printf("rhizod warden: shadow restart candidate instance=%q", app.Name)
		}
		return
	}

	charge := budget.Charge{Key: "restart_oci/" + app.Name, Max: app.MaxPerHour, Window: time.Hour, Gap: time.Duration(app.CooldownSec) * time.Second}
	if w.budget.Check(charge) != nil {
		return
	}
	l, err := w.leases.Instance(w.cfg.Host, app.Name).Acquire(ctx, "restart "+app.Name+", incident "+incID)
	if err != nil {
		if !errors.Is(err, lease.ErrBusy) {
			log.Printf("rhizod warden: %v", err)
		}
		return
	}
	defer l.Release()

	start := time.Now().UTC()
	started := false
	rErr := l.Act(l.Context(), "restart", app.Name, func(ctx context.Context) error {
		if err := w.nc.MayAct(ctx, "restart_oci", app.Name, w.cfg.Host, app.Name); err != nil {
			return err
		}
		// Counted last, so that a pause or a busy lease uses nothing up.
		return w.budget.Spend(charge)
	}, func(ctx context.Context) error {
		started = true
		return w.runner.RestartInstance(ctx, app.Name)
	})
	if !started {
		log.Printf("rhizod warden: %v", rErr)
		return
	}
	result := "restarted"
	detail := "restarted unhealthy OCI instance from state=" + state
	if rErr != nil {
		result = "failed"
		detail = rErr.Error()
	}
	end := time.Now().UTC()
	_ = w.nc.PublishAudit(protocol.AuditEvent{
		Host:       w.cfg.Host,
		Event:      "warden_oci_restart",
		IncidentID: incID,
		Unit:       "incus:" + app.Name,
		Action:     "restart",
		Result:     result,
		Detail:     detail,
	})
	if w.oc != nil {
		w.oc.CreateSpan(ctx, opik.Span{
			TraceID:   incID,
			Name:      "warden_oci_restart",
			Type:      "tool",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"hypervisor": w.cfg.Host, "instance": app.Name, "state": state},
			Output:    map[string]any{"result": result, "detail": detail},
		})
	}
}

func (w *Warden) handleSnapshotRequest(ctx context.Context, msg *nats.Msg) {
	if !w.nc.Gate().Allow("snapshot", w.cfg.Host) {
		return
	}

	// Nobody gets an answer to a message that does not prove its sender or was used before.
	req, _, err := envelope.Receive[SnapshotRequest](w.guard, envelope.SnapshotRequest, msg)
	if err != nil {
		log.Printf("rhizod warden: %v", err)
		_ = w.flushMetrics()
		return
	}
	if req.Hypervisor != w.cfg.Host {
		return
	}
	start := time.Now().UTC()
	deny := func(reason string) {
		w.mu.Lock()
		w.grants["denied"]++
		w.mu.Unlock()
		_ = w.flushMetrics()

		grant := SnapshotGrant{
			RequestID:  req.RequestID,
			IncidentID: req.IncidentID,
			Hypervisor: w.cfg.Host,
			Instance:   req.Instance,
			Approved:   false,
			Reason:     reason,
			Timestamp:  time.Now().UTC(),
		}
		w.publishGrant(grant)
		if w.nc.Connected() {
			_ = w.nc.PublishAudit(protocol.AuditEvent{
				Host:       w.cfg.Host,
				Event:      "warden_snapshot_grant",
				IncidentID: req.IncidentID,
				Unit:       "incus:" + req.Instance,
				Action:     "snapshot_grant",
				Result:     "denied",
				Detail:     reason,
			})
		}
		if w.oc != nil && req.IncidentID != "" {
			end := time.Now().UTC()
			w.oc.CreateSpan(ctx, opik.Span{
				TraceID:   req.IncidentID,
				Name:      "warden_snapshot_grant",
				Type:      "guardrail",
				StartTime: start,
				EndTime:   &end,
				Input: map[string]any{
					"request_id": req.RequestID,
					"host":       req.Host,
					"instance":   req.Instance,
					"reason":     req.Reason,
				},
				Output: map[string]any{"approved": false, "reason": reason},
			})
		}
		log.Printf("rhizod warden: DENIED snapshot_req id=%s host=%s instance=%s reason=%q",
			req.RequestID, req.Host, req.Instance, reason)
	}

	// 1. Non-empty identifiers with safe format.
	if req.RequestID == "" || !IsValidIdentifier(req.Host) || !IsValidIdentifier(req.Instance) {
		deny("invalid or missing request_id, host, or instance")
		return
	}
	// 2. Subject matches claimed host.
	if msg.Subject != SnapshotRequestSubject(req.Host) {
		deny(fmt.Sprintf("subject %q does not match host %q", msg.Subject, req.Host))
		return
	}
	// 3. Self-only scope.
	if req.Host != req.Instance {
		deny(fmt.Sprintf("cross-host snapshot denied: host=%s cannot snapshot instance=%s", req.Host, req.Instance))
		return
	}
	// 4. Instance must be in rollback_allowlist.
	if err := w.mayRollBack(req.Instance); err != nil {
		deny(err.Error())
		return
	}
	// 5. Fail-closed pause/quorum check for hypervisor and instance.
	if paused, reason, err := w.nc.IsPaused(ctx, w.cfg.Host); paused || err != nil {
		deny("warden paused or quorum lost: " + reason)
		return
	}
	if paused, reason, err := w.nc.IsPaused(ctx, req.Instance); paused || err != nil {
		deny("instance paused or quorum lost: " + reason)
		return
	}
	// 6. Do not collide with a backup.
	if w.runner.BackupActive(ctx) {
		deny(w.cfg.BackupUnit + " is currently active")
		return
	}
	// 7. Instance must exist on this hypervisor.
	instances, err := w.runner.ListInstances(ctx)
	if err != nil {
		deny("failed to list local instances: " + err.Error())
		return
	}
	var target *InstanceInfo
	for i := range instances {
		if instances[i].Name == req.Instance {
			target = &instances[i]
			break
		}
	}
	if target == nil {
		deny(fmt.Sprintf("instance %q not found on %s", req.Instance, w.cfg.Host))
		return
	}
	if !target.Complete() {
		deny(fmt.Sprintf("incus cannot describe %q at the moment", req.Instance))
		return
	}
	// 8. Rollback timeout bounds.
	rollbackSec := req.RollbackAfterSec
	if rollbackSec == 0 {
		rollbackSec = 300
	}
	if rollbackSec < w.cfg.MinRollbackSec || rollbackSec > w.cfg.MaxRollbackSec {
		deny(fmt.Sprintf("rollback_after_sec=%d outside bounds [%d, %d]",
			rollbackSec, w.cfg.MinRollbackSec, w.cfg.MaxRollbackSec))
		return
	}
	if !w.nc.Gate().Allow("grant", req.Instance) {
		return
	}
	// 9. The guest is reserved on disk before anything is done to it. An open recovery refuses a second one.
	if !w.claim(req.Instance) {
		deny(fmt.Sprintf("the warden is at work on %q", req.Instance))
		return
	}
	defer w.unclaim(req.Instance)
	shortID := protocol.SanitizeToken(req.RequestID)
	if len(shortID) > 8 {
		shortID = shortID[len(shortID)-8:]
	}
	snapName := fmt.Sprintf("rhizod-%s-%s", time.Now().UTC().Format("20060102-150405"), shortID)
	boot, _, err := w.uptime()
	if err != nil {
		deny("no reliable time: " + err.Error())
		return
	}
	rec, err := changeRecovery(w.dir, req.Instance, func(r *Recovery) (*Recovery, error) {
		if r != nil {
			return nil, fmt.Errorf("an earlier recovery of %q is %s", req.Instance, r.State)
		}
		r = &Recovery{ID: protocol.NewIncidentID(), RequestID: req.RequestID, IncidentID: req.IncidentID, Instance: req.Instance,
			UUID: target.UUID(), Location: target.Location, Snapshot: snapName, Boot: boot}
		r.to(Reserved, req.Reason)
		return r, nil
	})
	if err != nil {
		deny(err.Error())
		return
	}
	// Without a grant the guest changes nothing, so there is nothing to go back from.
	refuse := func(reason string) {
		w.finish(rec, "no grant: "+reason)
		deny(reason)
	}
	if err := w.leases.Journal().Add(rec.record(journal.Started, "")); err != nil {
		refuse(err.Error())
		return
	}
	// A snapshot in the middle of a repair would be a bad state to go back to.
	l, err := w.leases.Instance(w.cfg.Host, req.Instance).Acquire(ctx, "snapshot "+req.Instance+", request "+req.RequestID)
	if err != nil {
		refuse(err.Error())
		return
	}
	defer l.Release()
	if err := l.Act(l.Context(), "snapshot", req.Instance, func(ctx context.Context) error {
		return w.nc.MayAct(ctx, "snapshot", req.Instance, w.cfg.Host, req.Instance)
	}, func(ctx context.Context) error {
		return w.runner.CreateSnapshot(ctx, req.Instance, snapName)
	}); err != nil {
		if l.Context().Err() != nil {
			deny("create snapshot broke off: " + err.Error())
			w.again(ctx, req.Instance, 10*time.Second) // closed when Incus has finished
			return
		}
		refuse("create snapshot failed: " + err.Error())
		return
	}

	w.pruneOldRhizodSnapshots(l, *target, snapName)

	after, err := w.runner.ListInstances(ctx)
	if err != nil {
		refuse("look at the snapshot: " + err.Error())
		return
	}
	var created time.Time
	for _, i := range after {
		for _, s := range i.Snapshots {
			if i.Name == req.Instance && i.UUID() == rec.UUID && s.Name == snapName {
				created = s.CreatedAt
			}
		}
	}
	if created.IsZero() {
		refuse("the new snapshot is not there")
		return
	}
	_, up, err := w.uptime()
	if err != nil {
		refuse("no reliable time: " + err.Error())
		return
	}
	w.checkListening()
	deadline := time.Now().UTC().Add(time.Duration(rollbackSec) * time.Second)
	grace := time.Duration(w.cfg.RestoreGraceSec) * time.Second
	if _, err := w.change(req.Instance, rec.ID, []string{Reserved}, func(r *Recovery) {
		r.SnapshotCreated = created
		r.ArmedAt, r.Deadline = up, up+time.Duration(rollbackSec)*time.Second
		r.RestoreUntil = r.Deadline + grace
		r.to(Armed, fmt.Sprintf("report expected within %d s", rollbackSec))
	}); err != nil {
		refuse("cannot record the grant: " + err.Error())
		return
	}
	w.mu.Lock()
	w.grants["approved"]++
	w.mu.Unlock()
	w.again(ctx, req.Instance, time.Duration(rollbackSec)*time.Second+20*time.Millisecond)
	_ = w.flushMetrics()

	// The guest starts as soon as it has the grant, and needs the lease for that. From here on the recovery on disk keeps
	// a second snapshot away, and the claim keeps this Warden from anything else in the guest until this function ends.
	l.Release()
	w.publishGrant(SnapshotGrant{
		RequestID:    req.RequestID,
		IncidentID:   req.IncidentID,
		Hypervisor:   w.cfg.Host,
		Instance:     req.Instance,
		Approved:     true,
		SnapshotName: snapName,
		ExpiresAt:    deadline,
		RestoreUntil: deadline.Add(grace),
		State:        Armed,
		Reason:       "approved",
		Timestamp:    time.Now().UTC(),
	})

	if w.nc.Connected() {
		_ = w.nc.PublishAudit(protocol.AuditEvent{
			Host:       w.cfg.Host,
			Event:      "warden_snapshot_grant",
			IncidentID: req.IncidentID,
			Unit:       "incus:" + req.Instance,
			Action:     "snapshot_grant",
			Result:     "approved",
			Detail:     fmt.Sprintf("snapshot=%s rollback_after_sec=%d", snapName, rollbackSec),
		})
	}
	if w.oc != nil && req.IncidentID != "" {
		end := time.Now().UTC()
		w.oc.CreateSpan(ctx, opik.Span{
			TraceID:   req.IncidentID,
			Name:      "warden_snapshot_grant",
			Type:      "tool",
			StartTime: start,
			EndTime:   &end,
			Input: map[string]any{
				"request_id":         req.RequestID,
				"host":               req.Host,
				"instance":           req.Instance,
				"rollback_after_sec": rollbackSec,
				"reason":             req.Reason,
			},
			Output: map[string]any{
				"approved":      true,
				"snapshot_name": snapName,
				"expires_at":    deadline.Format(time.RFC3339),
			},
		})
	}
	log.Printf("rhizod warden: APPROVED snapshot_req id=%s instance=%s snap=%s rollback_after=%ds",
		req.RequestID, req.Instance, snapName, rollbackSec)
}

func (w *Warden) pruneOldRhizodSnapshots(l *lease.Lease, inst InstanceInfo, keepSnap string) {
	cutoff := time.Now().UTC().Add(-time.Duration(w.cfg.SnapshotKeepDays) * 24 * time.Hour)
	for _, s := range inst.Snapshots {
		if s.Name == keepSnap {
			continue
		}
		if !strings.HasPrefix(s.Name, "rhizod-") {
			continue
		}
		if s.CreatedAt.IsZero() || !s.CreatedAt.Before(cutoff) {
			continue
		}
		if err := l.Act(l.Context(), "prune", inst.Name, func(ctx context.Context) error {
			return w.nc.MayAct(ctx, "prune", inst.Name, w.cfg.Host, inst.Name)
		}, func(ctx context.Context) error {
			return w.runner.DeleteSnapshot(ctx, inst.Name, s.Name)
		}); err != nil {
			log.Printf("rhizod warden: prune %s/%s failed: %v", inst.Name, s.Name, err)
		} else {
			log.Printf("rhizod warden: pruned expired snapshot %s/%s", inst.Name, s.Name)
		}
	}
}

func (w *Warden) publishGrant(g SnapshotGrant) {
	if !w.nc.Gate().Allow("grant", w.cfg.Host) {
		return
	}

	if !w.nc.Connected() {
		return
	}
	if err := w.sign.Publish(w.nc.Conn(), envelope.SnapshotGrant, SnapshotGrantSubject(w.cfg.Host, g.RequestID), g); err != nil {
		log.Printf("rhizod warden: answer to %s not sent: %v", g.RequestID, err)
	}
}

func (w *Warden) handleBootVerified(ctx context.Context, msg *nats.Msg) {
	if !w.nc.Gate().Allow("grant", w.cfg.Host) {
		return
	}

	bv, _, err := envelope.Receive[BootVerified](w.guard, envelope.BootVerified, msg)
	if err != nil {
		log.Printf("rhizod warden: %v", err)
		_ = w.flushMetrics()
		return
	}
	if bv.Hypervisor != w.cfg.Host {
		return
	}
	if msg.Subject != BootVerifiedSubject(bv.Host) {
		log.Printf("rhizod warden: boot_verified subject mismatch %q vs host %q", msg.Subject, bv.Host)
		return
	}
	if bv.Host != bv.Instance {
		log.Printf("rhizod warden: boot_verified cross-host rejected host=%s instance=%s", bv.Host, bv.Instance)
		return
	}

	w.report(ctx, bv)
}

// report takes the word of a guest about itself. It is written down also while nothing may be changed.
func (w *Warden) report(ctx context.Context, bv BootVerified) {
	r, err := readRecovery(recoveryPath(w.dir, bv.Instance))
	if err != nil {
		log.Printf("rhizod warden: %v", err)
		return
	}
	if r == nil || r.RequestID != bv.RequestID {
		// The answer to an earlier report can be lost.
		if last, err := readRecovery(lastPath(w.dir, bv.Instance)); err == nil && last != nil && last.RequestID == bv.RequestID {
			w.answer(last, "closed")
		}
		return
	}
	boot, up, err := w.uptime()
	if err != nil || boot != r.Boot {
		w.tend(ctx, r.Instance)
		return
	}
	word := "unhealthy"
	if bv.Healthy {
		word = "healthy"
	}
	said := "the guest reports " + word + ": " + bv.Detail
	beat := w.lastBeat(r.Instance)
	now, err := w.change(r.Instance, r.ID, []string{r.State}, func(r *Recovery) {
		switch {
		case r.State == Armed && !bv.Healthy:
			r.to(Due, said)
		case r.State == Armed && up < r.Deadline:
			r.Beat = beat
			w.confirming(r, up)
			r.to(Confirming, said)
		case r.State == Armed, r.State == Due && bv.Healthy, r.State == Confirming && !r.RolledBack && !bv.Healthy:
			r.to(Frozen, "late or in conflict: "+said)
		case len(r.History) == 0 || r.History[len(r.History)-1].Why != said:
			r.to(r.State, said)
		}
	})
	if errors.Is(err, errGone) {
		return // it has moved on in this moment. The guest repeats its report
	}
	if err != nil {
		w.mu.Lock()
		w.doubt[r.Instance] = r.RequestID
		w.mu.Unlock()
		return
	}
	if now.State != r.State {
		if now.State == Frozen {
			if err := w.leases.Journal().Add(now.record(journal.Unknown, said)); err != nil {
				log.Printf("rhizod warden: %v", err)
			}
		}
		w.note(now, now.State, said)
	}
	w.answer(now, now.State)
	w.tend(ctx, r.Instance)
}

func (w *Warden) answer(r *Recovery, state string) {
	w.publishGrant(SnapshotGrant{RequestID: r.RequestID, IncidentID: r.IncidentID, Hypervisor: w.cfg.Host, Instance: r.Instance,
		Approved: true, SnapshotName: r.Snapshot, State: state, Reason: "report received", Timestamp: time.Now().UTC()})
}

// brokerHosts gives the first labels of the host names in url.
func brokerHosts(urls string) map[string]bool {
	out := map[string]bool{}
	for _, u := range strings.Split(urls, ",") {
		if p, err := url.Parse(strings.TrimSpace(u)); err == nil && p.Hostname() != "" {
			out[strings.SplitN(p.Hostname(), ".", 2)[0]] = true
		}
	}
	return out
}

// mayRollBack tells whether instance is a guest whose latest data may be lost.
func (w *Warden) mayRollBack(instance string) error {
	if !w.allowlist[instance] {
		return fmt.Errorf("instance %q is not in %s rollback_allowlist", instance, w.cfg.Host)
	}
	// It would forget what it has confirmed to the other brokers, also leases and pauses.
	if w.brokers[instance] {
		return fmt.Errorf("instance %q holds a broker, which must not go back in time", instance)
	}
	return nil
}

// settledWork tells whether work with an unknown end is over. What a rollback has left is the matter of its recovery. If
// that is missing, a guest that does not run needs a person.
func settledWork(ctx context.Context, runner IncusRunner, dir string, work lease.Work) (string, error) {
	if err := runner.Settled(ctx, work.Target); err != nil {
		return "", err
	}
	list, err := runner.ListInstances(ctx)
	if err != nil {
		return "", err
	}
	state := "gone"
	for _, i := range list {
		if i.Name == work.Target {
			if !i.Complete() {
				return "", fmt.Errorf("incus cannot describe %s at the moment", work.Target)
			}
			state = strings.ToLower(i.Status)
		}
	}
	if work.Op == "rollback" && state != "running" {
		// A recovery that is only reserved or armed belongs to a later request.
		if r, err := readRecovery(recoveryPath(dir, work.Target)); err != nil || r == nil || r.State == Reserved || r.State == Armed {
			return "", fmt.Errorf("%s is %s after a rollback that broke off", work.Target, state)
		}
	}
	return state, nil
}

// acquireForRollback waits for other work on the guest, but not for ever: the guest may be broken, and the rollback stops
// everything in it anyway. Work of this hypervisor on the guest is never overtaken.
func (w *Warden) acquireForRollback(ctx context.Context, instance string) (*lease.Lease, error) {
	res := w.leases.Instance(w.cfg.Host, instance)
	for end := time.Now().Add(w.rollbackWait); ; {
		l, err := res.Acquire(ctx, "roll back "+instance)
		if err != nil && time.Now().After(end) {
			l, err = res.AcquireOver(ctx, "roll back "+instance)
			if err != nil {
				return nil, err
			}
		}
		if err == nil {
			return l, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// rolledBack reports a rollback that has begun. An error needs a person, because the guest may be stopped.
func (w *Warden) rolledBack(r *Recovery, err error, start time.Time, logs string) {
	why := ""
	if n := len(r.History); n > 0 {
		why = r.History[n-1].Why
	}
	result, detail := "restored", fmt.Sprintf("trigger=%s snapshot=%s", why, r.Snapshot)
	if err != nil {
		result, detail = "failed", err.Error()
		w.freeze(r, detail)
	}
	w.mu.Lock()
	w.rollbacks[result]++
	w.mu.Unlock()
	_ = w.flushMetrics()

	end := time.Now().UTC()
	if w.nc.Connected() {
		_ = w.nc.PublishAudit(protocol.AuditEvent{
			Host:       w.cfg.Host,
			Event:      "warden_rollback",
			IncidentID: r.IncidentID,
			Unit:       "incus:" + r.Instance,
			Action:     "snapshot_restore",
			Result:     result,
			Detail:     detail,
		})
	}
	if w.oc != nil && r.IncidentID != "" {
		w.oc.CreateSpan(context.Background(), opik.Span{
			TraceID:   r.IncidentID,
			Name:      "warden_rollback",
			Type:      "tool",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"request_id": r.RequestID, "instance": r.Instance, "snapshot_name": r.Snapshot, "trigger": why},
			Output:    map[string]any{"result": result, "detail": detail, "captured_logs": logs},
		})
	}
	log.Printf("rhizod warden: ROLLBACK %s instance=%s snap=%s (%s)", result, r.Instance, r.Snapshot, detail)
}

func boolGauge(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (w *Warden) flushMetrics() error {
	if w.cfg.MetricsFile == "" {
		return nil
	}
	w.metricsMu.Lock()
	defer w.metricsMu.Unlock()
	recoveries := ListRecoveries(w.dir)
	w.mu.Lock()
	var b strings.Builder
	b.WriteString("# HELP rhizod_warden_up Always 1 when rhizod warden is running.\n")
	b.WriteString("# TYPE rhizod_warden_up gauge\n")
	b.WriteString("rhizod_warden_up 1\n")
	b.WriteString("# HELP rhizod_warden_nats_connected 1 when connected to NATS JetStream over mTLS.\n")
	b.WriteString("# TYPE rhizod_warden_nats_connected gauge\n")
	fmt.Fprintf(&b, "rhizod_warden_nats_connected %d\n", boolGauge(w.connected))
	b.WriteString("# HELP rhizod_warden_paused 1 when global or host kill-switch is active.\n")
	b.WriteString("# TYPE rhizod_warden_paused gauge\n")
	fmt.Fprintf(&b, "rhizod_warden_paused %d\n", boolGauge(w.paused))
	b.WriteString("# HELP rhizod_warden_safe_island 1 when failing closed due to lost quorum.\n")
	b.WriteString("# TYPE rhizod_warden_safe_island gauge\n")
	fmt.Fprintf(&b, "rhizod_warden_safe_island %d\n", boolGauge(w.safeIsland))
	b.WriteString("# HELP rhizod_warden_zpool_healthy 1 when zpool status -x reports all pools healthy.\n")
	b.WriteString("# TYPE rhizod_warden_zpool_healthy gauge\n")
	fmt.Fprintf(&b, "rhizod_warden_zpool_healthy %d\n", boolGauge(w.zpoolHealthy))
	b.WriteString("# HELP rhizod_warden_armed_rollbacks Recoveries of guests that are not closed yet, in any state.\n")
	b.WriteString("# TYPE rhizod_warden_armed_rollbacks gauge\n")
	fmt.Fprintf(&b, "rhizod_warden_armed_rollbacks %d\n", len(recoveries))
	b.WriteString("# HELP rhizod_warden_recoveries Open recoveries by state. frozen needs a person.\n")
	b.WriteString("# TYPE rhizod_warden_recoveries gauge\n")
	for _, st := range []string{Reserved, Armed, Due, Restoring, Confirming, Frozen} {
		n := 0
		for _, r := range recoveries {
			if r.State == st {
				n++
			}
		}
		fmt.Fprintf(&b, "rhizod_warden_recoveries{state=%q} %d\n", st, n)
	}

	if len(w.recoveryProbeAt) > 0 {
		names := make([]string, 0, len(w.recoveryProbeAt))
		for n := range w.recoveryProbeAt {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("# HELP rhizod_warden_recovery_probe_result 1 when the last cross-host recovery probe passed.\n")
		b.WriteString("# TYPE rhizod_warden_recovery_probe_result gauge\n")
		for _, n := range names {
			fmt.Fprintf(&b, "rhizod_warden_recovery_probe_result{instance=%q} %d\n", n, boolGauge(w.recoveryProbeOK[n]))
		}
		b.WriteString("# HELP rhizod_warden_recovery_probe_timestamp_seconds When the cross-host recovery probe last ran.\n")
		b.WriteString("# TYPE rhizod_warden_recovery_probe_timestamp_seconds gauge\n")
		for _, n := range names {
			fmt.Fprintf(&b, "rhizod_warden_recovery_probe_timestamp_seconds{instance=%q} %d\n", n, w.recoveryProbeAt[n].Unix())
		}
	}
	if len(w.ociRunning) > 0 {
		names := make([]string, 0, len(w.ociRunning))
		for n := range w.ociRunning {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("# HELP rhizod_warden_oci_running 1 when declared Incus OCI app is Running.\n")
		b.WriteString("# TYPE rhizod_warden_oci_running gauge\n")
		for _, n := range names {
			fmt.Fprintf(&b, "rhizod_warden_oci_running{instance=%q} %d\n", n, boolGauge(w.ociRunning[n]))
		}
		b.WriteString("# HELP rhizod_warden_oci_healthy 1 when declared Incus OCI app passes status and probe checks.\n")
		b.WriteString("# TYPE rhizod_warden_oci_healthy gauge\n")
		for _, n := range names {
			fmt.Fprintf(&b, "rhizod_warden_oci_healthy{instance=%q} %d\n", n, boolGauge(w.ociHealthy[n]))
		}
	}
	if len(w.replicaRunning) > 0 {
		names := make([]string, 0, len(w.replicaRunning))
		for n := range w.replicaRunning {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("# HELP rhizod_warden_replica_running 1 when a standby backup replica is unexpectedly Running.\n")
		b.WriteString("# TYPE rhizod_warden_replica_running gauge\n")
		for _, n := range names {
			fmt.Fprintf(&b, "rhizod_warden_replica_running{instance=%q} %d\n", n, boolGauge(w.replicaRunning[n]))
		}
	}
	if len(w.grants) > 0 {
		keys := make([]string, 0, len(w.grants))
		for k := range w.grants {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP rhizod_warden_grants_total SnapshotGrant decisions issued by the warden.\n")
		b.WriteString("# TYPE rhizod_warden_grants_total counter\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_warden_grants_total{result=%q} %d\n", k, w.grants[k])
		}
	}
	if len(w.rollbacks) > 0 {
		keys := make([]string, 0, len(w.rollbacks))
		for k := range w.rollbacks {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP rhizod_warden_rollbacks_total Autonomous ZFS rollback outcomes.\n")
		b.WriteString("# TYPE rhizod_warden_rollbacks_total counter\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_warden_rollbacks_total{result=%q} %d\n", k, w.rollbacks[k])
		}
	}
	w.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(w.cfg.MetricsFile), 0o755); err != nil {
		return err
	}
	b.WriteString(w.nc.Gate().Metrics())
	b.WriteString(mesh.ControlMetrics(w.nc.Gate().Role(), w.nc.ControlUsable()))
	b.WriteString(redact.Default.Metrics(w.nc.Gate().Role()))
	b.WriteString(w.care.Metrics(w.nc.Gate().Role()))
	b.WriteString(w.ownMetrics())
	b.WriteString(w.budget.Metrics(w.nc.Gate().Role()))
	if w.leases != nil {
		b.WriteString(w.leases.Metrics(w.nc.Gate().Role(), "warden."))
	}
	b.WriteString(envelope.Metrics(w.guard))
	return durable.Publish(w.cfg.MetricsFile, []byte(b.String()))
}
