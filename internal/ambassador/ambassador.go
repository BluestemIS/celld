package ambassador

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/nats-io/nats.go"
)

// Config configures the Mesh Ambassador notification coalescer.
type Config struct {
	Host              string      `yaml:"host"`
	Hypervisor        string      `yaml:"hypervisor"`
	NATS              mesh.Config `yaml:"nats"`
	OpikUIURL         string      `yaml:"opik_ui_url"`
	CoalesceWindowSec int         `yaml:"coalesce_window_sec"`
	TerminalGraceSec  int         `yaml:"terminal_grace_sec"`
	NtfyURL           string      `yaml:"ntfy_url"`
	NtfyTopic         string      `yaml:"ntfy_topic"`
	NtfyTokenEnv      string      `yaml:"ntfy_token_env"`
	DigestLogFile     string      `yaml:"digest_log_file"`
	MetricsFile       string      `yaml:"metrics_file"`
	HeartbeatSec      int         `yaml:"heartbeat_sec"`
	QdrantURL         string      `yaml:"qdrant_url"`
	QdrantKeyFile     string      `yaml:"qdrant_key_file"` // a key that may only read is enough
	QdrantCollection  string      `yaml:"qdrant_collection"`
	KBRecallEnabled   bool        `yaml:"kb_recall_enabled"`
	EmbedURL          string      `yaml:"embed_url"`
	EmbedModel        string      `yaml:"embed_model"`
	MinScore          float64     `yaml:"min_score"`
}

func (c *Config) applyDefaults() {
	if c.Host == "" {
		c.Host = "ambassador"
	}
	if c.CoalesceWindowSec <= 0 {
		c.CoalesceWindowSec = 15
	}
	if c.TerminalGraceSec <= 0 {
		c.TerminalGraceSec = 3
	}
	if c.DigestLogFile == "" {
		c.DigestLogFile = "/var/lib/rhizod/ambassador-digests.jsonl"
	}
	if c.HeartbeatSec <= 0 {
		c.HeartbeatSec = 15
	}
	if c.QdrantCollection == "" {
		c.QdrantCollection = "rhizod_antibodies"
	}
	if c.MinScore <= 0 {
		c.MinScore = 0.55
	}
}

// KBHint is a read-only known-fix suggestion attached to human-attention digests.
type KBHint struct {
	ID     string  `json:"id"`
	Source string  `json:"source,omitempty"`
	Title  string  `json:"title,omitempty"`
	KBPath string  `json:"kb_path,omitempty"`
	Unit   string  `json:"unit,omitempty"`
	Score  float64 `json:"score"`
}

// DigestEvent is one deduplicated structured event in a coalesced incident thread.
type DigestEvent struct {
	Timestamp time.Time `json:"ts"`
	Host      string    `json:"host"`
	Event     string    `json:"event"`
	Unit      string    `json:"unit,omitempty"`
	Result    string    `json:"result,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// IncidentDigest is the single coalesced notification/log record emitted per IncidentID.
type IncidentDigest struct {
	IncidentID     string        `json:"incident_id"`
	OpenedAt       time.Time     `json:"opened_at"`
	FlushedAt      time.Time     `json:"flushed_at"`
	Severity       string        `json:"severity"` // critical | warning | info
	Outcome        string        `json:"outcome"`  // merged | rolled_back | relapsed | escalated | healed | in_progress
	Title          string        `json:"title"`
	Summary        string        `json:"summary"`
	Hosts          []string      `json:"hosts"`
	Units          []string      `json:"units,omitempty"`
	InhibitedHosts []string      `json:"inhibited_hosts,omitempty"`
	EventCount     int           `json:"event_count"`
	Events         []DigestEvent `json:"events"`
	KBHints        []KBHint      `json:"kb_hints,omitempty"`
	OpikTraceURL   string        `json:"opik_trace_url,omitempty"`
}

type thread struct {
	incidentID string
	openedAt   time.Time
	deadline   time.Time
	timer      *time.Timer
	seen       map[string]bool
	hosts      map[string]bool
	units      map[string]bool
	inhibited  map[string]bool
	events     []DigestEvent
	terminal   bool
}

type antibodyKey struct {
	outcome string
	status  string
}

type meshSnapshot struct {
	quorumOK           bool
	replicasConfigured int
	replicasOnline     int
	leader             string
	globalPaused       bool
	activeInhibits     int
	nodes              []nodeSample
	antibodies         map[antibodyKey]int
}

type nodeSample struct {
	node       string
	hypervisor string
	healthy    bool
	ageSec     float64
}

// Ambassador subscribes to mesh events, coalesces multi-host cascades by IncidentID,
// and emits one structured digest per incident to DigestLogFile and (optionally) ntfy.
type Ambassador struct {
	cfg  Config
	nc   *mesh.Client
	http *http.Client

	mu              sync.Mutex
	threads         map[string]*thread
	digestsTotal    map[string]uint64
	eventsCoalesced uint64
	digestsFlushed  uint64
	mesh            meshSnapshot
	shuttingDown    bool
}

// New constructs an Ambassador daemon.
func New(cfg Config, nc *mesh.Client) *Ambassador {
	cfg.applyDefaults()
	return &Ambassador{
		cfg:          cfg,
		nc:           nc,
		http:         &http.Client{Timeout: 8 * time.Second},
		threads:      make(map[string]*thread),
		digestsTotal: make(map[string]uint64),
	}
}

var terminalEvents = map[string]bool{
	"proposal_merged":   true,
	"proposal_undone":   true,
	"warden_rollback":   true,
	"antibody_verified": true,
	"antibody_relapsed": true,
	"t2_failed":         true,
	"recovered":         true,
}

// Run subscribes to mesh event subjects, publishes heartbeats, and flushes coalesced digests until ctx ends.
func (a *Ambassador) Run(ctx context.Context) error {
	subs := []struct {
		subject string
		fn      func(*nats.Msg)
	}{
		{"mesh.audit.>", a.handleAudit},
		{"mesh.symptoms.>", a.handleSymptom},
		{"mesh.inhibit.>", a.handleInhibit},
		{"mesh.host.*.recovered", a.handleRecovered},
	}
	for _, s := range subs {
		sub, err := a.nc.SubscribeAll(s.subject, s.fn)
		if err != nil {
			return fmt.Errorf("subscribe %s: %w", s.subject, err)
		}
		defer func(sub *nats.Subscription) { _ = sub.Unsubscribe() }(sub)
	}
	_ = a.nc.Conn().FlushTimeout(2 * time.Second)
	log.Printf("rhizod ambassador running host=%s coalesce=%ds grace=%ds ntfy=%v log=%s",
		a.cfg.Host, a.cfg.CoalesceWindowSec, a.cfg.TerminalGraceSec, a.cfg.NtfyURL != "" && a.cfg.NtfyTopic != "", a.cfg.DigestLogFile)

	a.publishHeartbeat()
	a.sampleMeshState(ctx)
	_ = a.flushMetrics()

	tk := time.NewTicker(time.Duration(a.cfg.HeartbeatSec) * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			a.shutdownFlush()
			return nil
		case <-tk.C:
			a.publishHeartbeat()
			a.sampleMeshState(ctx)
			_ = a.flushMetrics()
		}
	}
}

func (a *Ambassador) shutdownFlush() {
	a.mu.Lock()
	a.shuttingDown = true
	pending := make([]*thread, 0, len(a.threads))
	for id, th := range a.threads {
		if th.timer != nil {
			th.timer.Stop()
		}
		pending = append(pending, th)
		delete(a.threads, id)
	}
	a.mu.Unlock()
	for _, th := range pending {
		a.emitDigestWithHints(th, false)
	}
}

func (a *Ambassador) handleAudit(m *nats.Msg) {
	var ev protocol.AuditEvent
	if json.Unmarshal(m.Data, &ev) != nil || ev.IncidentID == "" {
		return
	}
	a.record(ev.IncidentID, DigestEvent{
		Timestamp: nonZero(ev.Timestamp),
		Host:      ev.Host,
		Event:     ev.Event,
		Unit:      ev.Unit,
		Result:    ev.Result,
		Detail:    ev.Detail,
	})
}

func (a *Ambassador) handleSymptom(m *nats.Msg) {
	var s protocol.Symptom
	if json.Unmarshal(m.Data, &s) != nil || s.IncidentID == "" {
		return
	}
	host := s.Observer
	if host == "" {
		host = s.Host
	}
	a.record(s.IncidentID, DigestEvent{
		Timestamp: nonZero(s.Timestamp),
		Host:      host,
		Event:     "symptom",
		Unit:      s.Unit,
		Result:    s.State,
		Detail:    fmt.Sprintf("dep=%s code=%s", s.Dependency, s.Code),
	})
}

func (a *Ambassador) handleInhibit(m *nats.Msg) {
	var inh protocol.Inhibit
	if json.Unmarshal(m.Data, &inh) != nil || inh.IncidentID == "" {
		return
	}
	a.record(inh.IncidentID, DigestEvent{
		Timestamp: nonZero(inh.Timestamp),
		Host:      inh.OwnerHost,
		Event:     "inhibit_set",
		Unit:      inh.Upstream,
		Result:    "active",
		Detail:    inh.Reason,
	})
}

func (a *Ambassador) handleRecovered(m *nats.Msg) {
	var r protocol.Recovered
	if json.Unmarshal(m.Data, &r) != nil || r.IncidentID == "" {
		return
	}
	a.record(r.IncidentID, DigestEvent{
		Timestamp: nonZero(r.Timestamp),
		Host:      r.OwnerHost,
		Event:     "recovered",
		Unit:      r.Upstream,
		Result:    "ok",
	})
}

func nonZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func (a *Ambassador) record(incID string, ev DigestEvent) {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	th, exists := a.threads[incID]
	if !exists {
		th = &thread{
			incidentID: incID,
			openedAt:   now,
			deadline:   now.Add(time.Duration(a.cfg.CoalesceWindowSec) * time.Second),
			seen:       make(map[string]bool),
			hosts:      make(map[string]bool),
			units:      make(map[string]bool),
			inhibited:  make(map[string]bool),
		}
		a.threads[incID] = th
		th.timer = time.AfterFunc(time.Duration(a.cfg.CoalesceWindowSec)*time.Second, func() {
			a.flushThread(incID)
		})
	}

	dedupKey := strings.Join([]string{ev.Host, ev.Event, ev.Unit, ev.Result}, "\x00")
	if th.seen[dedupKey] {
		a.mu.Unlock()
		return
	}
	th.seen[dedupKey] = true
	th.events = append(th.events, ev)
	a.eventsCoalesced++
	if ev.Host != "" {
		th.hosts[ev.Host] = true
		if ev.Event == "inhibited" {
			th.inhibited[ev.Host] = true
		}
	}
	if ev.Unit != "" {
		th.units[ev.Unit] = true
	}

	if terminalEvents[ev.Event] {
		th.terminal = true
		grace := time.Duration(a.cfg.TerminalGraceSec) * time.Second
		graceDeadline := now.Add(grace)
		if graceDeadline.Before(th.deadline) {
			th.deadline = graceDeadline
			th.timer.Reset(grace)
		}
	}
	a.mu.Unlock()
}

func (a *Ambassador) flushThread(incID string) {
	a.mu.Lock()
	th, ok := a.threads[incID]
	if !ok {
		a.mu.Unlock()
		return
	}
	delete(a.threads, incID)
	a.mu.Unlock()
	a.emitDigest(th)
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *Ambassador) emitDigest(th *thread) {
	a.emitDigestWithHints(th, true)
}

func (a *Ambassador) emitDigestWithHints(th *thread, allowKBRecall bool) {
	has := make(map[string]bool, len(th.events))
	inPlace := 0 // changes that were not taken back
	for _, ev := range th.events {
		has[ev.Event] = true
		switch ev.Event {
		case "proposal_merged":
			inPlace++
		case "proposal_undone":
			inPlace--
		}
	}

	outcome := "in_progress"
	switch {
	case has["breaker_tripped"]:
		outcome = "breaker_tripped"
	case has["peer_silent"]:
		outcome = "peer_silent"
	case has["earned_demoted"]:
		outcome = "earned_demoted"
	case has["proposal_undone"] && inPlace <= 0:
		outcome = "undone"
	case has["proposal_merged"]:
		outcome = "merged"
	case has["warden_rollback"]:
		outcome = "rolled_back"
	case has["antibody_relapsed"]:
		outcome = "relapsed"
	case has["t2_failed"] || has["proposal_rejected"] || has["proposal_peer_rejected"]:
		outcome = "escalated"
	case has["antibody_verified"] || has["t2_fixed"] || has["reflex_ok"] || has["recovered"]:
		outcome = "healed"
	}

	severity := "info"
	switch outcome {
	case "breaker_tripped", "rolled_back", "relapsed", "escalated", "undone":
		severity = "critical"
	case "peer_silent":
		severity = "warning"
		for _, ev := range th.events {
			if ev.Event == "peer_silent" && strings.Contains(ev.Detail, "correlated_hv_outage=") {
				severity = "critical"
				break
			}
		}
	case "earned_demoted", "in_progress":
		severity = "warning"
	}

	hosts := sortedKeys(th.hosts)
	units := sortedKeys(th.units)
	inhibited := sortedKeys(th.inhibited)

	target := "mesh"
	if len(hosts) > 0 {
		target = hosts[0]
	}
	if len(units) > 0 {
		target += "/" + units[0]
	}
	title := fmt.Sprintf("[rhizod %s] %s (%s)", outcome, target, shortID(th.incidentID))

	var sb strings.Builder
	fmt.Fprintf(&sb, "Incident %s (%d events, hosts=%s", shortID(th.incidentID), len(th.events), strings.Join(hosts, ","))
	if len(inhibited) > 0 {
		fmt.Fprintf(&sb, ", inhibited=%s", strings.Join(inhibited, ","))
	}
	sb.WriteString(")\n")
	for _, ev := range th.events {
		line := fmt.Sprintf("- %s %s", ev.Host, ev.Event)
		if ev.Unit != "" {
			line += " " + ev.Unit
		}
		if ev.Result != "" {
			line += " (" + ev.Result + ")"
		}
		sb.WriteString(line + "\n")
	}

	var kbHints []KBHint
	if allowKBRecall && a.cfg.KBRecallEnabled && (outcome == "escalated" || outcome == "relapsed" || outcome == "rolled_back" || outcome == "undone") {
		kbHints = a.lookupKBHints(units, th.events)
	}
	if len(kbHints) > 0 {
		sb.WriteString("Possible known fixes:\n")
		for _, h := range kbHints {
			src := h.Source
			if src == "" {
				src = "verified"
			}
			label := h.Title
			if label == "" {
				label = h.Unit
			}
			if h.KBPath != "" {
				fmt.Fprintf(&sb, "- [%s %.2f] %s (%s)\n", src, h.Score, label, h.KBPath)
			} else {
				fmt.Fprintf(&sb, "- [%s %.2f] %s\n", src, h.Score, label)
			}
		}
	}

	opikURL := strings.TrimRight(strings.TrimSpace(a.cfg.OpikUIURL), "/")
	digest := IncidentDigest{
		IncidentID:     th.incidentID,
		OpenedAt:       th.openedAt,
		FlushedAt:      time.Now().UTC(),
		Severity:       severity,
		Outcome:        outcome,
		Title:          title,
		Summary:        strings.TrimSpace(sb.String()),
		Hosts:          hosts,
		Units:          units,
		InhibitedHosts: inhibited,
		EventCount:     len(th.events),
		Events:         th.events,
		KBHints:        kbHints,
		OpikTraceURL:   opikURL,
	}

	a.appendDigestLog(digest)
	if a.cfg.NtfyURL != "" && a.cfg.NtfyTopic != "" {
		a.sendNtfy(digest)
	}

	a.mu.Lock()
	a.digestsTotal[outcome]++
	a.digestsFlushed++
	a.mu.Unlock()
	_ = a.flushMetrics()
	log.Printf("rhizod ambassador: flushed digest incident=%s outcome=%s events=%d hosts=%v inhibited=%v",
		shortID(digest.IncidentID), digest.Outcome, digest.EventCount, digest.Hosts, digest.InhibitedHosts)
}

func (a *Ambassador) lookupKBHints(units []string, events []DigestEvent) []KBHint {
	if !a.cfg.KBRecallEnabled || strings.TrimSpace(a.cfg.QdrantURL) == "" || strings.TrimSpace(a.cfg.EmbedURL) == "" {
		return nil
	}
	latestDetail := ""
	for i := len(events) - 1; i >= 0; i-- {
		if d := strings.TrimSpace(events[i].Detail); d != "" {
			latestDetail = d
			break
		}
	}
	query := strings.TrimSpace(strings.Join(units, " ") + " " + latestDetail)
	if query == "" {
		return nil
	}
	mc := memory.New(memory.Config{
		Enabled:       true,
		QdrantURL:     a.cfg.QdrantURL,
		QdrantKeyFile: a.cfg.QdrantKeyFile,
		Collection:    a.cfg.QdrantCollection,
		EmbedURL:      a.cfg.EmbedURL,
		EmbedModel:    a.cfg.EmbedModel,
		TopK:          5,
		MinScore:      a.cfg.MinScore,
	})
	if mc == nil {
		return nil
	}
	qctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rr, err := mc.RecallForHost(qctx, query, "")
	if err != nil {
		log.Printf("rhizod ambassador: kb recall failed (failing open): %v", err)
		return nil
	}
	var out []KBHint
	for _, h := range rr.Remedies {
		if ok, _ := memory.AdmitVerified(h.Antibody, ""); !ok {
			continue
		}
		title := h.Antibody.Title
		if title == "" {
			title = h.Antibody.RootCause
		}
		if title == "" {
			title = h.Antibody.ErrorSig
		}
		out = append(out, KBHint{
			ID:     h.ID,
			Source: h.Antibody.Source,
			Title:  redact.Default.Text("notify", title),
			KBPath: h.Antibody.KBPath,
			Unit:   h.Antibody.Unit,
			Score:  h.Score,
		})
		if len(out) >= 2 {
			break
		}
	}
	return out
}

func shortID(id string) string {
	if len(id) <= 13 {
		return id
	}
	return id[:13]
}

func (a *Ambassador) appendDigestLog(d IncidentDigest) {
	if a.cfg.DigestLogFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.cfg.DigestLogFile), 0o755); err != nil {
		log.Printf("rhizod ambassador: mkdir digest log failed: %v", err)
		return
	}
	b, err := redact.Default.Marshal("notify", d)
	if err != nil {
		return
	}
	f, err := os.OpenFile(a.cfg.DigestLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		log.Printf("rhizod ambassador: open digest log failed: %v", err)
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func (a *Ambassador) sendNtfy(d IncidentDigest) {
	if !a.nc.Gate().Allow("notify", a.cfg.Host) {
		return
	}

	prio := 3
	tags := []string{"rhizod", "white_check_mark"}
	if d.Severity == "critical" {
		prio = 4
		tags = []string{"rhizod", "warning"}
	} else if d.Severity == "warning" {
		prio = 3
		tags = []string{"rhizod", "mag"}
	}
	payload := map[string]any{
		"topic":    a.cfg.NtfyTopic,
		"title":    d.Title,
		"message":  d.Summary,
		"priority": prio,
		"tags":     tags,
	}
	if d.OpikTraceURL != "" {
		payload["click"] = d.OpikTraceURL
	}
	raw, err := redact.Default.Marshal("notify", payload)
	if err != nil {
		return
	}
	url := strings.TrimRight(a.cfg.NtfyURL, "/")
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.NtfyTokenEnv != "" {
		if tok := os.Getenv(a.cfg.NtfyTokenEnv); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := a.http.Do(req)
	if err != nil {
		log.Printf("rhizod ambassador: ntfy post failed: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("rhizod ambassador: ntfy post returned %s", resp.Status)
	}
}

func (a *Ambassador) publishHeartbeat() {
	if !a.nc.Connected() {
		return
	}
	a.mu.Lock()
	active := len(a.threads)
	flushed := a.digestsFlushed
	a.mu.Unlock()
	_ = a.nc.PublishHeartbeat(protocol.Heartbeat{
		Host:       a.cfg.Host,
		Hypervisor: a.cfg.Hypervisor,
		Healthy:    true,
		Units: map[string]string{
			"active_incidents": fmt.Sprintf("%d", active),
			"digests_flushed":  fmt.Sprintf("%d", flushed),
		},
	})
}

func (a *Ambassador) sampleMeshState(ctx context.Context) {
	snap := meshSnapshot{
		antibodies: make(map[antibodyKey]int),
	}
	if a.nc.Connected() {
		if st, err := a.nc.ClusterStatus(); err == nil {
			if mode, _ := st["mode"].(string); mode == "standalone" {
				snap.replicasConfigured = 1
				snap.replicasOnline = 1
				snap.quorumOK = true
			} else {
				if cfgRep, ok := st["configured_replicas"].(int); ok {
					snap.replicasConfigured = cfgRep
				}
				if ldr, ok := st["leader"].(string); ok {
					snap.leader = ldr
				}
				online := 0
				if snap.leader != "" {
					online++
				}
				if reps, ok := st["replicas"].([]map[string]any); ok {
					for _, r := range reps {
						if off, _ := r["offline"].(bool); !off {
							online++
						}
					}
				}
				snap.replicasOnline = online
				if snap.replicasConfigured > 0 {
					need := snap.replicasConfigured/2 + 1
					snap.quorumOK = snap.leader != "" && online >= need
				}
			}
		}
		if paused, _, err := a.nc.IsPaused(ctx, ""); err == nil {
			snap.globalPaused = paused
		}
		if hbs, err := a.nc.ListHeartbeats(); err == nil || len(hbs) > 0 {
			now := time.Now().UTC()
			snap.nodes = make([]nodeSample, 0, len(hbs))
			for _, hb := range hbs {
				age := now.Sub(hb.Timestamp).Seconds()
				if age < 0 {
					age = 0
				}
				snap.nodes = append(snap.nodes, nodeSample{
					node:       hb.Host,
					hypervisor: hb.Hypervisor,
					healthy:    hb.Healthy,
					ageSec:     age,
				})
			}
			sort.Slice(snap.nodes, func(i, j int) bool { return snap.nodes[i].node < snap.nodes[j].node })
		}
		if inhs, err := a.nc.ListInhibits(); err == nil {
			snap.activeInhibits = len(inhs)
		}
	}

	if qURL := strings.TrimRight(strings.TrimSpace(a.cfg.QdrantURL), "/"); qURL != "" {
		qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		body := []byte(`{"limit":250,"with_payload":true,"with_vector":false}`)
		req, err := http.NewRequestWithContext(qctx, http.MethodPost,
			fmt.Sprintf("%s/collections/%s/points/scroll", qURL, a.cfg.QdrantCollection), bytes.NewReader(body))
		if err == nil {
			err = memory.SetKey(req, a.cfg.QdrantKeyFile)
		}
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, rerr := a.http.Do(req); rerr == nil {
				if resp.StatusCode < 300 {
					var parsed struct {
						Result struct {
							Points []struct {
								Payload struct {
									Source  string `json:"source"`
									Outcome string `json:"outcome"`
									Status  string `json:"status"`
									Revoked bool   `json:"revoked"`
								} `json:"payload"`
							} `json:"points"`
						} `json:"result"`
					}
					if json.NewDecoder(resp.Body).Decode(&parsed) == nil {
						for _, p := range parsed.Result.Points {
							outcome := p.Payload.Outcome
							if outcome == "" {
								outcome = "unknown"
							}
							status := p.Payload.Status
							if p.Payload.Revoked {
								status = "revoked"
							} else if status == "" {
								if p.Payload.Source == memory.SourceCurated {
									status = "curated"
								} else {
									status = "legacy"
								}
							} else if p.Payload.Source == memory.SourceCurated && status == "verified" {
								status = "curated"
							}
							snap.antibodies[antibodyKey{outcome: outcome, status: status}]++
						}
					}
				}
				_ = resp.Body.Close()
			}
		}
	}

	a.mu.Lock()
	a.mesh = snap
	a.mu.Unlock()
}

func (a *Ambassador) flushMetrics() error {
	if a.cfg.MetricsFile == "" {
		return nil
	}
	connected := 0
	if a.nc.Connected() {
		connected = 1
	}
	a.mu.Lock()
	var b strings.Builder
	b.WriteString("# HELP rhizod_ambassador_up Always 1 when rhizod ambassador is running.\n")
	b.WriteString("# TYPE rhizod_ambassador_up gauge\n")
	b.WriteString("rhizod_ambassador_up 1\n")
	b.WriteString("# HELP rhizod_ambassador_nats_connected 1 when connected to NATS over mTLS.\n")
	b.WriteString("# TYPE rhizod_ambassador_nats_connected gauge\n")
	fmt.Fprintf(&b, "rhizod_ambassador_nats_connected %d\n", connected)
	b.WriteString("# HELP rhizod_ambassador_active_incidents Number of open coalescing incident threads.\n")
	b.WriteString("# TYPE rhizod_ambassador_active_incidents gauge\n")
	fmt.Fprintf(&b, "rhizod_ambassador_active_incidents %d\n", len(a.threads))
	b.WriteString("# HELP rhizod_ambassador_events_coalesced_total Deduplicated mesh events ingested.\n")
	b.WriteString("# TYPE rhizod_ambassador_events_coalesced_total counter\n")
	fmt.Fprintf(&b, "rhizod_ambassador_events_coalesced_total %d\n", a.eventsCoalesced)
	if len(a.digestsTotal) > 0 {
		keys := make([]string, 0, len(a.digestsTotal))
		for k := range a.digestsTotal {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP rhizod_ambassador_digests_total Incident digests emitted by outcome.\n")
		b.WriteString("# TYPE rhizod_ambassador_digests_total counter\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_ambassador_digests_total{outcome=%q} %d\n", k, a.digestsTotal[k])
		}
	}

	quorumOK := 0
	if a.mesh.quorumOK {
		quorumOK = 1
	}
	paused := 0
	if a.mesh.globalPaused {
		paused = 1
	}
	b.WriteString("# HELP rhizod_mesh_quorum_ok 1 when JetStream Raft quorum has a leader and majority.\n")
	b.WriteString("# TYPE rhizod_mesh_quorum_ok gauge\n")
	fmt.Fprintf(&b, "rhizod_mesh_quorum_ok %d\n", quorumOK)
	b.WriteString("# HELP rhizod_mesh_replicas_configured Configured JetStream replica count.\n")
	b.WriteString("# TYPE rhizod_mesh_replicas_configured gauge\n")
	fmt.Fprintf(&b, "rhizod_mesh_replicas_configured %d\n", a.mesh.replicasConfigured)
	b.WriteString("# HELP rhizod_mesh_replicas_online Currently online JetStream Raft replicas.\n")
	b.WriteString("# TYPE rhizod_mesh_replicas_online gauge\n")
	fmt.Fprintf(&b, "rhizod_mesh_replicas_online %d\n", a.mesh.replicasOnline)
	if a.mesh.leader != "" {
		b.WriteString("# HELP rhizod_mesh_quorum_leader Current JetStream Raft leader label.\n")
		b.WriteString("# TYPE rhizod_mesh_quorum_leader gauge\n")
		fmt.Fprintf(&b, "rhizod_mesh_quorum_leader{leader=%q} 1\n", a.mesh.leader)
	}
	b.WriteString("# HELP rhizod_mesh_paused 1 when global mesh kill-switch is active.\n")
	b.WriteString("# TYPE rhizod_mesh_paused gauge\n")
	fmt.Fprintf(&b, "rhizod_mesh_paused %d\n", paused)
	b.WriteString("# HELP rhizod_mesh_active_inhibits Number of active lateral inhibition beacons.\n")
	b.WriteString("# TYPE rhizod_mesh_active_inhibits gauge\n")
	fmt.Fprintf(&b, "rhizod_mesh_active_inhibits %d\n", a.mesh.activeInhibits)
	if len(a.mesh.nodes) > 0 {
		b.WriteString("# HELP rhizod_mesh_node_healthy 1 when node latest heartbeat reports healthy.\n")
		b.WriteString("# TYPE rhizod_mesh_node_healthy gauge\n")
		for _, c := range a.mesh.nodes {
			hv := 0
			if c.healthy {
				hv = 1
			}
			fmt.Fprintf(&b, "rhizod_mesh_node_healthy{node=%q,hypervisor=%q} %d\n", c.node, c.hypervisor, hv)
		}
		b.WriteString("# HELP rhizod_mesh_node_age_seconds Seconds since each node last published a heartbeat.\n")
		b.WriteString("# TYPE rhizod_mesh_node_age_seconds gauge\n")
		for _, c := range a.mesh.nodes {
			fmt.Fprintf(&b, "rhizod_mesh_node_age_seconds{node=%q,hypervisor=%q} %.1f\n", c.node, c.hypervisor, c.ageSec)
		}
	}
	if len(a.mesh.antibodies) > 0 {
		keys := make([]antibodyKey, 0, len(a.mesh.antibodies))
		for k := range a.mesh.antibodies {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].outcome != keys[j].outcome {
				return keys[i].outcome < keys[j].outcome
			}
			return keys[i].status < keys[j].status
		})
		b.WriteString("# HELP rhizod_mesh_antibodies_total Qdrant episodic antibodies grouped by outcome and durability status.\n")
		b.WriteString("# TYPE rhizod_mesh_antibodies_total gauge\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_mesh_antibodies_total{outcome=%q,status=%q} %d\n", k.outcome, k.status, a.mesh.antibodies[k])
		}
	}
	a.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(a.cfg.MetricsFile), 0o755); err != nil {
		return err
	}
	role := a.nc.Gate().Role()
	// Without the switch it cannot tell whether the mesh is paused, and reports that it is not.
	b.WriteString(a.nc.Gate().Metrics() + mesh.ControlMetrics(role, a.nc.ControlUsable()) + redact.Default.Metrics(role))
	return durable.Publish(a.cfg.MetricsFile, []byte(b.String()))
}
