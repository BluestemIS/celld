package perimeter

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// Config configures the strictly read-only FreeBSD perimeter sensor.
type Config struct {
	Host               string         `yaml:"host"`
	Hypervisor         string         `yaml:"hypervisor"`
	NATS               nervous.Config `yaml:"nats"`
	MetricsFile        string         `yaml:"metrics_file"`
	PollIntervalSec    int            `yaml:"poll_interval_sec"`
	SymptomCooldownSec int            `yaml:"symptom_cooldown_sec"`
	CheckPF            bool           `yaml:"check_pf"`
	PFStatusFile       string         `yaml:"pf_status_file"` // see ExecProbe
	Services           []string       `yaml:"services"`
	Interfaces         []string       `yaml:"interfaces"`
	DNSServer          string         `yaml:"dns_server"`
	DNSQueryName       string         `yaml:"dns_query_name"`
	BlockLedgerFile    string         `yaml:"block_ledger_file,omitempty"`
	ProtectedTargets   []string       `yaml:"protected_targets,omitempty"`
}

func (c *Config) applyDefaults() {
	if c.Host == "" {
		c.Host = "firewall"
	}
	if c.Hypervisor == "" {
		c.Hypervisor = "baremetal"
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 15
	}
	if c.SymptomCooldownSec <= 0 {
		c.SymptomCooldownSec = 60
	}
}

// Snapshot is the structured result of one read-only perimeter poll cycle.
type Snapshot struct {
	Host       string            `json:"host"`
	Timestamp  time.Time         `json:"ts"`
	Healthy    bool              `json:"healthy"`
	PFEnabled  bool              `json:"pf_enabled,omitempty"`
	PFUnknown  bool              `json:"pf_unknown,omitempty"`
	PFStates   int               `json:"pf_states,omitempty"`
	Services   map[string]bool   `json:"services,omitempty"`
	Interfaces map[string]bool   `json:"interfaces,omitempty"`
	DNSOK      bool              `json:"dns_ok,omitempty"`
	DNSDetail  string            `json:"dns_detail,omitempty"`
	Units      map[string]string `json:"units"`
}

// Sensor executes read-only perimeter probes and reports health/symptoms over mTLS NATS.
type Sensor struct {
	cfg    Config
	nc     *nervous.Client
	runner ProbeRunner
	ledger *BlockLedger // nil when strictly read-only (block_ledger_file empty)

	mu          sync.Mutex
	pfUnknown   bool
	unhealthy   map[string]bool
	lastSymptom map[string]time.Time
}

// New creates a read-only perimeter Sensor.
func New(cfg Config, nc *nervous.Client, runner ProbeRunner) *Sensor {
	cfg.applyDefaults()
	if runner == nil {
		runner = ExecProbe{PFStatusFile: cfg.PFStatusFile}
	}
	var ledger *BlockLedger
	if cfg.BlockLedgerFile != "" {
		pol, err := DefaultBlockPolicy(cfg.ProtectedTargets...)
		if err != nil {
			log.Printf("rhizod perimeter block policy invalid: %v", err)
		} else if l, lerr := OpenBlockLedger(cfg.BlockLedgerFile, pol); lerr != nil {
			log.Printf("rhizod perimeter block ledger disabled (%s): %v", cfg.BlockLedgerFile, lerr)
		} else {
			ledger = l
		}
	}
	return &Sensor{
		cfg:         cfg,
		nc:          nc,
		runner:      runner,
		ledger:      ledger,
		unhealthy:   make(map[string]bool),
		lastSymptom: make(map[string]time.Time),
	}
}

// ApplyBlock validates and persists a dynamic block request via BlockLedger.
// Fails closed when the ledger is disabled or the broker connection is down.
func (s *Sensor) ApplyBlock(req BlockRequest, brokerConnected bool) error {
	if s.ledger == nil {
		return fmt.Errorf("block ledger not configured on %s", s.cfg.Host)
	}
	return s.ledger.Apply(req, brokerConnected)
}

// Run polls immediately and then every PollIntervalSec until ctx is cancelled.
func (s *Sensor) Run(ctx context.Context) error {
	log.Printf("rhizod perimeter running host=%s pf=%v services=%v interfaces=%v dns=%s",
		s.cfg.Host, s.cfg.CheckPF, s.cfg.Services, s.cfg.Interfaces, s.cfg.DNSServer)
	s.PollOnce(ctx)
	tk := time.NewTicker(time.Duration(s.cfg.PollIntervalSec) * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tk.C:
			s.PollOnce(ctx)
		}
	}
}

// PollOnce runs all configured read-only checks, emits throttled symptoms/recoveries,
// publishes a heartbeat, and atomically updates the Prometheus textfile.
func (s *Sensor) PollOnce(ctx context.Context) Snapshot {
	now := time.Now().UTC()
	connected := s.nc != nil && s.nc.Connected()
	if s.ledger != nil {
		if expired, rerr := s.ledger.Reconcile(s.cfg.Host); rerr != nil {
			log.Printf("rhizod perimeter block ledger reconcile error: %v", rerr)
		} else if len(expired) > 0 {
			log.Printf("rhizod perimeter expired %d block(s) owned by %s: %v", len(expired), s.cfg.Host, expired)
		}
	}
	paused, safeIsland := false, false
	if s.nc != nil {
		p, _, perr := s.nc.IsPaused(ctx, s.cfg.Host)
		paused = p
		safeIsland = perr != nil
	}

	snap := Snapshot{
		Host:       s.cfg.Host,
		Timestamp:  now,
		Healthy:    true,
		Services:   make(map[string]bool, len(s.cfg.Services)),
		Interfaces: make(map[string]bool, len(s.cfg.Interfaces)),
		Units:      make(map[string]string),
	}

	if s.cfg.CheckPF {
		pf, err := s.runner.CheckPF(ctx)
		if err != nil {
			pf = PFStatus{Unknown: true, Detail: cmp.Or(pf.Detail, err.Error())}
		}
		snap.PFEnabled, snap.PFStates, snap.PFUnknown = pf.Enabled, pf.States, pf.Unknown
		s.notePF(pf)
		switch {
		case pf.Unknown:
			// No symptom: that the sensor is blind does not mean that the firewall is open.
			snap.Healthy = false
			snap.Units["pf"] = "unknown"
		case pf.Enabled:
			snap.Units["pf"] = "enabled"
			s.reportCheck(connected, "pf", "pf", true, pf.Detail)
		default:
			snap.Healthy = false
			snap.Units["pf"] = "disabled"
			s.reportCheck(connected, "pf", "pf", false, pf.Detail)
		}
	}

	for _, svc := range s.cfg.Services {
		ok, detail := s.runner.CheckService(ctx, svc)
		snap.Services[svc] = ok
		if ok {
			snap.Units["svc:"+svc] = "running"
		} else {
			snap.Healthy = false
			snap.Units["svc:"+svc] = "down"
		}
		s.reportCheck(connected, "svc:"+svc, svc, ok, detail)
	}

	for _, iface := range s.cfg.Interfaces {
		ok, detail := s.runner.CheckInterface(ctx, iface)
		snap.Interfaces[iface] = ok
		if ok {
			snap.Units["iface:"+iface] = "up"
		} else {
			snap.Healthy = false
			snap.Units["iface:"+iface] = "down"
		}
		s.reportCheck(connected, "iface:"+iface, iface, ok, detail)
	}

	if s.cfg.DNSServer != "" && s.cfg.DNSQueryName != "" {
		ok, detail := s.runner.CheckDNS(ctx, s.cfg.DNSServer, s.cfg.DNSQueryName)
		snap.DNSOK = ok
		snap.DNSDetail = detail
		if ok {
			snap.Units["dns:"+s.cfg.DNSServer] = "ok"
		} else {
			snap.Healthy = false
			snap.Units["dns:"+s.cfg.DNSServer] = "failed"
		}
		s.reportCheck(connected, "dns:"+s.cfg.DNSServer, s.cfg.DNSServer, ok, detail)
	}

	if connected {
		_ = s.nc.PublishHeartbeat(protocol.Heartbeat{
			Host:       s.cfg.Host,
			Hypervisor: s.cfg.Hypervisor,
			Healthy:    snap.Healthy,
			SafeIsland: safeIsland,
			Paused:     paused && !safeIsland,
			Units:      snap.Units,
		})
	}
	if err := s.flushMetrics(connected, snap); err != nil {
		log.Printf("rhizod perimeter: flush metrics failed: %v", err)
	}
	return snap
}

// notePF logs when the status of PF becomes unknown or known again.
func (s *Sensor) notePF(pf PFStatus) {
	s.mu.Lock()
	changed := s.pfUnknown != pf.Unknown
	s.pfUnknown = pf.Unknown
	s.mu.Unlock()
	if changed && pf.Unknown {
		log.Printf("rhizod perimeter: the status of pf is unknown: %s", pf.Detail)
	} else if changed {
		log.Printf("rhizod perimeter: the status of pf is known again: %s", pf.Detail)
	}
}

func (s *Sensor) reportCheck(connected bool, key, unit string, ok bool, detail string) {
	now := time.Now().UTC()
	s.mu.Lock()
	wasUnhealthy := s.unhealthy[key]
	if ok {
		delete(s.unhealthy, key)
		delete(s.lastSymptom, key)
		s.mu.Unlock()
		if wasUnhealthy && connected {
			_ = s.nc.PublishAudit(protocol.AuditEvent{
				Host:   s.cfg.Host,
				Event:  "perimeter_recovered",
				Unit:   unit,
				Action: "observe",
				Result: "ok",
				Detail: detail,
			})
		}
		return
	}

	s.unhealthy[key] = true
	last, hasLast := s.lastSymptom[key]
	shouldEmit := !hasLast || now.Sub(last) >= time.Duration(s.cfg.SymptomCooldownSec)*time.Second
	if shouldEmit {
		s.lastSymptom[key] = now
	}
	s.mu.Unlock()

	if shouldEmit && connected {
		_ = s.nc.PublishSymptom(protocol.Symptom{
			IncidentID: protocol.NewIncidentID(),
			Observer:   s.cfg.Host,
			Host:       s.cfg.Host,
			Unit:       unit,
			Dependency: "perimeter:" + key,
			State:      "unhealthy",
			Code:       detail,
		})
	}
}

func boolGauge(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Sensor) flushMetrics(connected bool, snap Snapshot) error {
	if s.cfg.MetricsFile == "" {
		return nil
	}
	var b strings.Builder
	b.WriteString("# HELP rhizod_perimeter_up Always 1 when rhizod perimeter sensor is running.\n")
	b.WriteString("# TYPE rhizod_perimeter_up gauge\n")
	b.WriteString("rhizod_perimeter_up 1\n")
	b.WriteString("# HELP rhizod_perimeter_nats_connected 1 when connected to NATS JetStream over mTLS.\n")
	b.WriteString("# TYPE rhizod_perimeter_nats_connected gauge\n")
	fmt.Fprintf(&b, "rhizod_perimeter_nats_connected %d\n", boolGauge(connected))

	if s.cfg.CheckPF {
		b.WriteString("# HELP rhizod_perimeter_pf_known 0 if the sensor cannot tell whether PF is enabled. The next two series are then missing.\n")
		b.WriteString("# TYPE rhizod_perimeter_pf_known gauge\n")
		fmt.Fprintf(&b, "rhizod_perimeter_pf_known %d\n", boolGauge(!snap.PFUnknown))
	}
	if s.cfg.CheckPF && !snap.PFUnknown {
		b.WriteString("# HELP rhizod_perimeter_pf_enabled 1 when PF packet filter is enabled.\n")
		b.WriteString("# TYPE rhizod_perimeter_pf_enabled gauge\n")
		fmt.Fprintf(&b, "rhizod_perimeter_pf_enabled %d\n", boolGauge(snap.PFEnabled))
		b.WriteString("# HELP rhizod_perimeter_pf_states Current PF state table entry count.\n")
		b.WriteString("# TYPE rhizod_perimeter_pf_states gauge\n")
		fmt.Fprintf(&b, "rhizod_perimeter_pf_states %d\n", snap.PFStates)
	}
	if len(snap.Services) > 0 {
		keys := make([]string, 0, len(snap.Services))
		for k := range snap.Services {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP rhizod_perimeter_service_running 1 when perimeter service status exits 0.\n")
		b.WriteString("# TYPE rhizod_perimeter_service_running gauge\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_perimeter_service_running{service=%q} %d\n", k, boolGauge(snap.Services[k]))
		}
	}
	if len(snap.Interfaces) > 0 {
		keys := make([]string, 0, len(snap.Interfaces))
		for k := range snap.Interfaces {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP rhizod_perimeter_iface_up 1 when interface is UP, RUNNING, and link active.\n")
		b.WriteString("# TYPE rhizod_perimeter_iface_up gauge\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_perimeter_iface_up{iface=%q} %d\n", k, boolGauge(snap.Interfaces[k]))
		}
	}
	if s.cfg.DNSServer != "" && s.cfg.DNSQueryName != "" {
		b.WriteString("# HELP rhizod_perimeter_dns_ok 1 when DNS probe against local resolver succeeds.\n")
		b.WriteString("# TYPE rhizod_perimeter_dns_ok gauge\n")
		fmt.Fprintf(&b, "rhizod_perimeter_dns_ok %d\n", boolGauge(snap.DNSOK))
	}

	if err := os.MkdirAll(filepath.Dir(s.cfg.MetricsFile), 0o755); err != nil {
		return err
	}
	b.WriteString(s.nc.Gate().Metrics())
	// The sensor changes nothing, but it tells the mesh whether its host is paused.
	b.WriteString(nervous.ControlMetrics(s.nc.Gate().Role(), s.nc.ControlUsable()))
	b.WriteString(redact.Default.Metrics(s.nc.Gate().Role()))
	return durable.Publish(s.cfg.MetricsFile, []byte(b.String()))
}
