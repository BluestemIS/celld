package dashboard

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/mesh"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/warden"
	"github.com/nats-io/nats.go"
)

const (
	maxEventsBuffer    = 500
	replayEventsMax    = 400
	replayProposalsMax = 150
	heartbeatStaleSec  = 45.0
)

type incidentThread struct {
	id        string
	openedAt  time.Time
	updatedAt time.Time
	rootHost  string
	hosts     map[string]bool
	units     map[string]bool
	inhibited map[string]bool
	seen      map[string]bool
	events    []StreamEvent
}

type promState struct {
	connected    bool
	units        []UnitStatus
	apps         []AppStatus
	wardens      []WardenView
	perimeter    PerimeterView
	pfStates60m  []SparkPoint
	healthy60m   []SparkPoint
	nodeNATSConn map[string]bool
	updateResult map[string]string
}

type natsState struct {
	connected      bool
	lastErr        string
	pausedGlobal   bool
	pauseReason    string
	pauseUpdatedBy string
	pausedHosts    []PauseHostView
	quorum         QuorumStatus
	heartbeats     []protocol.Heartbeat
	inhibits       []protocol.Inhibit
	leases         []LeaseView
}

type sseMsg struct {
	event string
	data  []byte
}

// Collector aggregates strictly read-only mesh state from mTLS NATS JetStream,
// Prometheus, and Qdrant, and fans out live events to SSE subscribers.
type Collector struct {
	cfg  Config
	http *http.Client

	mu           sync.RWMutex
	seq          uint64
	events       []StreamEvent
	eventMinutes map[int64]int
	incidents    map[string]*incidentThread
	proposals    map[string]*ProposalView
	natsData     natsState
	promData     promState
	antibodies   []memory.Antibody
	qdrantOK     bool

	subMu sync.Mutex
	subs  map[chan sseMsg]struct{}

	stateDirtyCh chan struct{}
}

// NewCollector constructs a Collector without starting network I/O.
func NewCollector(cfg Config) *Collector {
	cfg.ApplyDefaults()
	return &Collector{
		cfg:          cfg,
		http:         &http.Client{Timeout: 8 * time.Second},
		eventMinutes: make(map[int64]int),
		incidents:    make(map[string]*incidentThread),
		proposals:    make(map[string]*ProposalView),
		natsData: natsState{
			quorum: QuorumStatus{Mode: "unknown"},
		},
		promData: promState{
			nodeNATSConn: make(map[string]bool),
			updateResult: make(map[string]string),
		},
		subs:         make(map[chan sseMsg]struct{}),
		stateDirtyCh: make(chan struct{}, 1),
	}
}

// Run starts all read-only background polling and streaming goroutines until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		c.runNATS(ctx)
	}()
	go func() {
		defer wg.Done()
		c.runPrometheus(ctx)
	}()
	go func() {
		defer wg.Done()
		c.runQdrant(ctx)
	}()
	go func() {
		defer wg.Done()
		c.runSnapshotBroadcaster(ctx)
	}()

	<-ctx.Done()
	wg.Wait()
}

// Subscribe registers a new SSE listener channel.
func (c *Collector) Subscribe() chan sseMsg {
	ch := make(chan sseMsg, 64)
	c.subMu.Lock()
	c.subs[ch] = struct{}{}
	c.subMu.Unlock()
	return ch
}

// Unsubscribe removes and closes an SSE listener channel.
func (c *Collector) Unsubscribe(ch chan sseMsg) {
	c.subMu.Lock()
	if _, ok := c.subs[ch]; ok {
		delete(c.subs, ch)
		close(ch)
	}
	c.subMu.Unlock()
}

func (c *Collector) broadcast(event string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := sseMsg{event: event, data: b}
	c.subMu.Lock()
	for ch := range c.subs {
		select {
		case ch <- msg:
		default:
			// Drop slow client updates rather than blocking ingestion.
		}
	}
	c.subMu.Unlock()
}

func (c *Collector) markDirty() {
	select {
	case c.stateDirtyCh <- struct{}{}:
	default:
	}
}

func (c *Collector) runSnapshotBroadcaster(ctx context.Context) {
	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			c.subMu.Lock()
			hasSubs := len(c.subs) > 0
			c.subMu.Unlock()
			if hasSubs {
				c.broadcast("snapshot", c.Snapshot())
			}
		case <-c.stateDirtyCh:
			c.subMu.Lock()
			hasSubs := len(c.subs) > 0
			c.subMu.Unlock()
			if hasSubs {
				c.broadcast("snapshot", c.Snapshot())
			}
		}
	}
}

func buildReadOnlyTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse ca cert %s", caFile)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

func (c *Collector) runNATS(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := c.connectAndObserveNATS(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("rhizodash: nats unavailable (%v); retrying in 5s", err)
			c.mu.Lock()
			c.natsData.connected = false
			c.natsData.lastErr = err.Error()
			c.mu.Unlock()
			c.markDirty()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *Collector) connectAndObserveNATS(ctx context.Context) error {
	if strings.TrimSpace(c.cfg.NATS.URL) == "" {
		return errors.New("RHIZODASH_NATS_URL not configured")
	}
	tlsCfg, err := buildReadOnlyTLSConfig(c.cfg.NATS.CertFile, c.cfg.NATS.KeyFile, c.cfg.NATS.CAFile)
	if err != nil {
		return err
	}
	// The state shown on the page. A dashboard that has given up would look like a mesh that is down.
	set := func(connected bool, why string) {
		c.mu.Lock()
		c.natsData.connected, c.natsData.lastErr = connected, why
		c.mu.Unlock()
		c.markDirty()
	}
	up := func() { set(true, "") }
	down := func(err error) {
		if err == nil {
			err = errors.New("nats disconnected")
		}
		set(false, err.Error())
	}
	nc, err := nats.Connect(c.cfg.NATS.URL, mesh.KeepTrying(tlsCfg, c.cfg.NATS.Name, up, down)...)
	if err != nil {
		return fmt.Errorf("connect nats: %w", err)
	}
	defer nc.Close()

	js, err := nc.JetStream(nats.MaxWait(4 * time.Second))
	if err != nil {
		return fmt.Errorf("jetstream context: %w", err)
	}

	up()
	log.Printf("rhizodash: connected read-only to NATS %s", c.cfg.NATS.URL)

	// Replay recent history from JetStream streams before streaming live events.
	c.replayStream(js, protocol.StreamEvents, replayEventsMax)
	c.replayStream(js, protocol.StreamProposals, replayProposalsMax)

	sub, err := nc.Subscribe("mesh.>", func(m *nats.Msg) {
		ev := c.IngestMessage(m.Subject, m.Data, time.Now().UTC())
		if ev != nil {
			c.broadcast("mesh_event", ev)
		}
	})
	if err != nil {
		return fmt.Errorf("subscribe mesh.>: %w", err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = nc.FlushTimeout(2 * time.Second)

	c.pollNATSState(nc, js)
	c.markDirty()

	tk := time.NewTicker(3 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tk.C:
			if nc.IsConnected() {
				c.pollNATSState(nc, js)
			} else {
				c.mu.Lock()
				c.natsData.connected = false
				c.mu.Unlock()
			}
		}
	}
}

func (c *Collector) replayStream(js nats.JetStreamContext, stream string, maxMsgs uint64) {
	info, err := js.StreamInfo(stream)
	if err != nil {
		log.Printf("rhizodash: replay stream %s info failed: %v", stream, err)
		return
	}
	if info.State.Msgs == 0 || info.State.LastSeq == 0 {
		return
	}
	start := info.State.FirstSeq
	if info.State.LastSeq >= maxMsgs {
		candidate := info.State.LastSeq - maxMsgs + 1
		if candidate > start {
			start = candidate
		}
	}
	replayed := 0
	for seq := start; seq <= info.State.LastSeq; seq++ {
		msg, err := js.GetMsg(stream, seq)
		if err != nil {
			continue
		}
		ts := msg.Time.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		if ev := c.IngestMessage(msg.Subject, msg.Data, ts); ev != nil {
			replayed++
		}
	}
	log.Printf("rhizodash: replayed %d events from %s (seq %d..%d)", replayed, stream, start, info.State.LastSeq)
}

func (c *Collector) pollNATSState(nc *nats.Conn, js nats.JetStreamContext) {
	ns := natsState{
		connected: nc.IsConnected(),
		quorum:    QuorumStatus{Mode: "unknown"},
	}

	// 1. JetStream Raft quorum status.
	if info, err := js.StreamInfo(protocol.StreamEvents); err == nil {
		if info.Cluster == nil {
			ns.quorum = QuorumStatus{
				OK:                 true,
				Mode:               "standalone",
				ConfiguredReplicas: info.Config.Replicas,
				OnlineReplicas:     1,
			}
		} else {
			reps := make([]ReplicaStatus, 0, len(info.Cluster.Replicas))
			online := 0
			if info.Cluster.Leader != "" {
				online++
			}
			for _, r := range info.Cluster.Replicas {
				reps = append(reps, ReplicaStatus{
					Name:    r.Name,
					Current: r.Current,
					Offline: r.Offline,
					Lag:     r.Lag,
				})
				if !r.Offline {
					online++
				}
			}
			sort.Slice(reps, func(i, j int) bool { return reps[i].Name < reps[j].Name })
			cfgRep := info.Config.Replicas
			need := cfgRep/2 + 1
			ns.quorum = QuorumStatus{
				OK:                 info.Cluster.Leader != "" && online >= need,
				Mode:               "cluster",
				Cluster:            info.Cluster.Name,
				Leader:             info.Cluster.Leader,
				ConfiguredReplicas: cfgRep,
				OnlineReplicas:     online,
				Replicas:           reps,
			}
		}
	} else {
		ns.lastErr = fmt.Sprintf("stream info: %v", err)
	}

	// 2. Read mesh_state KV strictly read-only (no Put/Delete ever).
	if stateKV, err := js.KeyValue(protocol.BucketState); err == nil {
		if keys, kerr := mesh.BucketKeys(js, protocol.BucketState, ">"); kerr == nil {
			var release, stop []byte
			for _, k := range keys {
				entry, gerr := stateKV.Get(k)
				if gerr != nil {
					continue
				}
				switch {
				case k == control.KeyRelease:
					release = entry.Value()
				case k == control.KeyStop:
					stop = entry.Value()
				case strings.HasPrefix(k, "hb."):
					var hb protocol.Heartbeat
					if json.Unmarshal(entry.Value(), &hb) == nil && hb.Host != "" {
						ns.heartbeats = append(ns.heartbeats, hb)
					}
				}
			}
			// Display only: signatures and age are checked by the roles that act.
			view, verr := control.Peek(release, stop)
			if verr != nil {
				ns.pausedGlobal, ns.pauseReason = true, "pause switch: "+verr.Error()
			}
			for scope, s := range view.Stops {
				if scope == control.All {
					ns.pausedGlobal, ns.pauseReason, ns.pauseUpdatedBy = true, s.Reason, s.By
				} else {
					ns.pausedHosts = append(ns.pausedHosts, PauseHostView{Host: scope, Reason: s.Reason, UpdatedBy: s.By, Timestamp: s.At})
				}
			}
			sort.Slice(ns.pausedHosts, func(i, j int) bool { return ns.pausedHosts[i].Host < ns.pausedHosts[j].Host })
			sort.Slice(ns.heartbeats, func(i, j int) bool { return ns.heartbeats[i].Host < ns.heartbeats[j].Host })
		} else {
			ns.lastErr = fmt.Sprintf("mesh_state keys: %v", kerr)
		}
	} else {
		ns.lastErr = fmt.Sprintf("open mesh_state: %v", err)
	}

	// 3. Read mesh_leases KV strictly read-only; filter expired entries in memory only.
	now := time.Now().UTC()
	if leasesKV, err := js.KeyValue(protocol.BucketLeases); err == nil {
		if keys, kerr := mesh.BucketKeys(js, protocol.BucketLeases, ">"); kerr == nil {
			for _, k := range keys {
				entry, gerr := leasesKV.Get(k)
				if gerr != nil {
					continue
				}
				switch {
				case strings.HasPrefix(k, "inhibit."):
					var inh protocol.Inhibit
					if json.Unmarshal(entry.Value(), &inh) == nil && now.Before(inh.ExpiresAt) {
						ns.inhibits = append(ns.inhibits, inh)
					}
				case strings.HasPrefix(k, "lease."):
					var lr protocol.LeaseRecord
					if json.Unmarshal(entry.Value(), &lr) == nil && now.Before(lr.ExpiresAt) {
						ns.leases = append(ns.leases, LeaseView{
							Key:       strings.TrimPrefix(k, "lease."),
							Owner:     lr.Owner,
							ExpiresAt: lr.ExpiresAt,
						})
					}
				}
			}
			sort.Slice(ns.inhibits, func(i, j int) bool { return ns.inhibits[i].Upstream < ns.inhibits[j].Upstream })
			sort.Slice(ns.leases, func(i, j int) bool { return ns.leases[i].Key < ns.leases[j].Key })
		} else {
			ns.lastErr = fmt.Sprintf("mesh_leases keys: %v", kerr)
		}
	}

	c.mu.Lock()
	c.natsData = ns
	c.mu.Unlock()
}

// IngestMessage parses one mesh.* NATS message into the event ring buffer, incident threads,
// and proposal index. Returns nil for heartbeat messages (which are tracked via KV snapshots).
func (c *Collector) IngestMessage(subject string, data []byte, fallbackTS time.Time) *StreamEvent {
	if strings.HasPrefix(subject, "mesh.host.") && strings.HasSuffix(subject, ".heartbeat") {
		return nil
	}
	if fallbackTS.IsZero() {
		fallbackTS = time.Now().UTC()
	}

	ev := &StreamEvent{
		Timestamp: fallbackTS.UTC(),
		Subject:   subject,
		Severity:  "info",
		Raw:       string(data),
	}

	switch {
	case strings.HasPrefix(subject, "mesh.symptoms."):
		var s protocol.Symptom
		if json.Unmarshal(data, &s) != nil {
			return nil
		}
		ev.Kind = "symptom"
		ev.Severity = "warn"
		if !s.Timestamp.IsZero() {
			ev.Timestamp = s.Timestamp.UTC()
		}
		ev.Host = firstNonEmpty(s.Observer, s.Host)
		ev.IncidentID = s.IncidentID
		ev.Unit = firstNonEmpty(s.Unit, s.Dependency)
		ev.Result = s.State
		ev.Detail = fmt.Sprintf("dep=%s code=%s", s.Dependency, s.Code)
		ev.Summary = fmt.Sprintf("symptom %s (%s: %s)", s.Dependency, s.State, s.Code)

	case strings.HasPrefix(subject, "mesh.inhibit."):
		var inh protocol.Inhibit
		if json.Unmarshal(data, &inh) != nil {
			return nil
		}
		ev.Kind = "inhibit"
		ev.Severity = "warn"
		if !inh.Timestamp.IsZero() {
			ev.Timestamp = inh.Timestamp.UTC()
		}
		ev.Host = inh.OwnerHost
		ev.IncidentID = inh.IncidentID
		ev.Unit = inh.Upstream
		ev.Result = "active"
		ev.Detail = inh.Reason
		ev.Summary = fmt.Sprintf("inhibit %s ttl=%ds (%s)", inh.Upstream, inh.TTLSeconds, inh.Reason)

	case strings.HasPrefix(subject, "mesh.host.") && strings.HasSuffix(subject, ".recovered"):
		var r protocol.Recovered
		if json.Unmarshal(data, &r) != nil {
			return nil
		}
		ev.Kind = "recovered"
		ev.Severity = "info"
		if !r.Timestamp.IsZero() {
			ev.Timestamp = r.Timestamp.UTC()
		}
		ev.Host = r.OwnerHost
		ev.IncidentID = r.IncidentID
		ev.Unit = r.Upstream
		ev.Result = "ok"
		ev.Summary = fmt.Sprintf("recovered %s", r.Upstream)

	case strings.HasPrefix(subject, "mesh.audit."):
		var a protocol.AuditEvent
		if json.Unmarshal(data, &a) != nil {
			return nil
		}
		ev.Kind = "audit"
		if !a.Timestamp.IsZero() {
			ev.Timestamp = a.Timestamp.UTC()
		}
		ev.Host = a.Host
		ev.IncidentID = a.IncidentID
		ev.Unit = a.Unit
		ev.Action = firstNonEmpty(a.Event, a.Action)
		if a.ActionID != "" {
			ev.Action = a.Action
		}
		ev.Result = a.Result
		ev.Detail = a.Detail
		ev.Severity = classifyAuditSeverity(a.Event, a.Result)
		ev.Summary = formatAuditSummary(a)

	case strings.HasPrefix(subject, "mesh.proposals.") && strings.HasSuffix(subject, ".submit"):
		var p gitops.Proposal
		if json.Unmarshal(data, &p) != nil || p.Diff == "" { // an undo has no diff. The Steward tells what came of it
			return nil
		}
		ev.Kind = "proposal"
		if !p.Timestamp.IsZero() {
			ev.Timestamp = p.Timestamp.UTC()
		}
		ev.Host = p.Host
		ev.IncidentID = p.IncidentID
		ev.Action = "proposal_submitted"
		ev.Unit = strings.Join(p.Files, ", ")
		ev.Detail = p.SymptomSummary
		ev.Summary = fmt.Sprintf("proposal %s (%s)", shortID(p.ProposalID), strings.Join(p.Files, ", "))
		c.recordProposal(&p)

	case strings.HasPrefix(subject, "mesh.proposals.review."):
		var rr gitops.ReviewRequest
		if json.Unmarshal(data, &rr) != nil {
			return nil
		}
		ev.Kind = "review"
		if !rr.Proposal.Timestamp.IsZero() {
			ev.Timestamp = rr.Proposal.Timestamp.UTC()
		}
		ev.Host = rr.GateHost
		ev.IncidentID = rr.Proposal.IncidentID
		ev.Action = "review_requested"
		ev.Unit = strings.Join(rr.Proposal.Files, ", ")
		ev.Summary = fmt.Sprintf("gate dispatched %s for peer review", shortID(rr.Proposal.ProposalID))
		c.recordReview(&rr)

	case strings.HasPrefix(subject, "mesh.proposals.") && strings.HasSuffix(subject, ".verdict"):
		var v gitops.PeerVerdict
		if json.Unmarshal(data, &v) != nil {
			return nil
		}
		ev.Kind = "verdict"
		if !v.Timestamp.IsZero() {
			ev.Timestamp = v.Timestamp.UTC()
		}
		ev.Host = v.ReviewerHost
		ev.IncidentID = v.IncidentID
		ev.Action = "peer_verdict"
		ev.Result = v.Decision
		ev.Detail = v.Critique
		if strings.EqualFold(v.Decision, "REJECT") {
			ev.Severity = "warn"
		}
		ev.Summary = fmt.Sprintf("peer %s %s %s", v.ReviewerHost, v.Decision, shortID(v.ProposalID))
		c.recordVerdict(&v)

	case strings.HasPrefix(subject, "mesh.proposals.result."):
		var r gitops.ProposalResult
		if json.Unmarshal(data, &r) != nil {
			return nil
		}
		ev.Kind = "result"
		if !r.Timestamp.IsZero() {
			ev.Timestamp = r.Timestamp.UTC()
		}
		ev.Host = r.Host
		ev.IncidentID = r.IncidentID
		ev.Action = "proposal_" + r.Status
		ev.Result = r.Status
		ev.Unit = strings.Join(r.Files, ", ")
		ev.Detail = r.Reason
		if r.Status != "merged" {
			ev.Severity = "warn"
		}
		sha := shortSHA(r.CommitSHA)
		if sha != "" {
			ev.Summary = fmt.Sprintf("proposal %s %s (%s)", shortID(r.ProposalID), r.Status, sha)
		} else {
			ev.Summary = fmt.Sprintf("proposal %s %s", shortID(r.ProposalID), r.Status)
		}
		c.recordProposalResult(&r)

	case strings.Contains(subject, ".warden.snapshot_req"):
		var req warden.SnapshotRequest
		if json.Unmarshal(data, &req) != nil {
			return nil
		}
		ev.Kind = "warden"
		if !req.Timestamp.IsZero() {
			ev.Timestamp = req.Timestamp.UTC()
		}
		ev.Host = req.Host
		ev.IncidentID = req.IncidentID
		ev.Action = "snapshot_req"
		ev.Unit = req.Instance
		ev.Detail = req.Reason
		ev.Summary = fmt.Sprintf("snapshot request %s -> %s (%ds)", req.Instance, req.Hypervisor, req.RollbackAfterSec)

	case strings.Contains(subject, ".warden.grant."):
		var g warden.SnapshotGrant
		if json.Unmarshal(data, &g) != nil {
			return nil
		}
		ev.Kind = "warden"
		if !g.Timestamp.IsZero() {
			ev.Timestamp = g.Timestamp.UTC()
		}
		ev.Host = g.Hypervisor
		ev.IncidentID = g.IncidentID
		ev.Action = "snapshot_grant"
		ev.Unit = g.Instance
		if g.Approved {
			ev.Result = "approved"
			ev.Summary = fmt.Sprintf("snapshot grant approved %s (%s)", g.Instance, g.SnapshotName)
		} else {
			ev.Result = "denied"
			ev.Severity = "warn"
			ev.Detail = g.Reason
			ev.Summary = fmt.Sprintf("snapshot grant denied %s (%s)", g.Instance, g.Reason)
		}

	case strings.Contains(subject, ".warden.boot_verified"):
		var bv warden.BootVerified
		if json.Unmarshal(data, &bv) != nil {
			return nil
		}
		ev.Kind = "warden"
		if !bv.Timestamp.IsZero() {
			ev.Timestamp = bv.Timestamp.UTC()
		}
		ev.Host = bv.Host
		ev.IncidentID = bv.IncidentID
		ev.Action = "boot_verified"
		ev.Unit = bv.Instance
		if bv.Healthy {
			ev.Result = "healthy"
			ev.Summary = fmt.Sprintf("boot verified healthy %s", bv.Instance)
		} else {
			ev.Result = "unhealthy"
			ev.Severity = "err"
			ev.Detail = bv.Detail
			ev.Summary = fmt.Sprintf("boot verified unhealthy %s", bv.Instance)
		}

	default:
		// Skip pull/state RPC chatter to keep the stream readable.
		if strings.Contains(subject, ".pull") || strings.Contains(subject, ".state.") {
			return nil
		}
		ev.Kind = "audit"
		ev.Summary = fmt.Sprintf("%s (%d bytes)", subject, len(data))
	}

	c.mu.Lock()
	c.seq++
	ev.Seq = c.seq

	c.events = append(c.events, *ev)
	if len(c.events) > maxEventsBuffer {
		c.events = c.events[len(c.events)-maxEventsBuffer:]
	}

	minuteBucket := ev.Timestamp.Truncate(time.Minute).Unix()
	c.eventMinutes[minuteBucket]++
	cutoff := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Minute).Unix()
	for k := range c.eventMinutes {
		if k < cutoff {
			delete(c.eventMinutes, k)
		}
	}

	if ev.IncidentID != "" {
		c.recordIncidentEventLocked(ev)
	}
	c.mu.Unlock()

	cp := *ev
	return &cp
}

func (c *Collector) recordIncidentEventLocked(ev *StreamEvent) {
	th, ok := c.incidents[ev.IncidentID]
	if !ok {
		th = &incidentThread{
			id:        ev.IncidentID,
			openedAt:  ev.Timestamp,
			updatedAt: ev.Timestamp,
			rootHost:  ev.Host,
			hosts:     make(map[string]bool),
			units:     make(map[string]bool),
			inhibited: make(map[string]bool),
			seen:      make(map[string]bool),
		}
		c.incidents[ev.IncidentID] = th
	}
	if ev.Timestamp.Before(th.openedAt) {
		th.openedAt = ev.Timestamp
	}
	if ev.Timestamp.After(th.updatedAt) {
		th.updatedAt = ev.Timestamp
	}
	if th.rootHost == "" && ev.Host != "" {
		th.rootHost = ev.Host
	}

	dedup := strings.Join([]string{ev.Kind, ev.Host, ev.Action, ev.Unit, ev.Result, ev.Summary}, "\x00")
	if th.seen[dedup] {
		return
	}
	th.seen[dedup] = true
	th.events = append(th.events, *ev)
	if ev.Host != "" {
		th.hosts[ev.Host] = true
		if ev.Action == "inhibited" {
			th.inhibited[ev.Host] = true
		}
	}
	if ev.Unit != "" {
		th.units[ev.Unit] = true
	}
}

func (c *Collector) getOrCreateProposalLocked(id string, ts time.Time) *ProposalView {
	pv, ok := c.proposals[id]
	if !ok {
		pv = &ProposalView{
			ProposalID: id,
			Status:     "submitted",
			Timestamp:  ts,
			UpdatedAt:  ts,
		}
		c.proposals[id] = pv
	}
	if ts.After(pv.UpdatedAt) {
		pv.UpdatedAt = ts
	}
	return pv
}

func (c *Collector) recordProposal(p *gitops.Proposal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pv := c.getOrCreateProposalLocked(p.ProposalID, p.Timestamp)
	cp := *p
	pv.Proposal = &cp
	pv.IncidentID = firstNonEmpty(pv.IncidentID, p.IncidentID)
	pv.Host = p.Host
	pv.Hypervisor = p.Hypervisor
	pv.Files = append([]string(nil), p.Files...)
	pv.Diff = p.Diff
	pv.SymptomSummary = p.SymptomSummary
	if pv.Timestamp.IsZero() || (!p.Timestamp.IsZero() && p.Timestamp.Before(pv.Timestamp)) {
		pv.Timestamp = p.Timestamp
	}
}

func (c *Collector) recordReview(rr *gitops.ReviewRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pv := c.getOrCreateProposalLocked(rr.Proposal.ProposalID, rr.Proposal.Timestamp)
	cp := *rr
	cp.Base = nil // the diff is enough to look at
	pv.Review = &cp
	pv.GateHost = rr.GateHost
	if pv.Proposal == nil {
		pcp := rr.Proposal
		pv.Proposal = &pcp
		pv.IncidentID = firstNonEmpty(pv.IncidentID, rr.Proposal.IncidentID)
		pv.Host = rr.Proposal.Host
		pv.Hypervisor = rr.Proposal.Hypervisor
		pv.Files = append([]string(nil), rr.Proposal.Files...)
		pv.Diff = rr.Proposal.Diff
		pv.SymptomSummary = rr.Proposal.SymptomSummary
	}
	if pv.Status == "submitted" {
		pv.Status = "in_review"
	}
}

func (c *Collector) recordVerdict(v *gitops.PeerVerdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pv := c.getOrCreateProposalLocked(v.ProposalID, v.Timestamp)
	cp := *v
	pv.Verdict = &cp
	pv.IncidentID = firstNonEmpty(pv.IncidentID, v.IncidentID)
	pv.ReviewerHost = v.ReviewerHost
	pv.ReviewerHypervisor = v.ReviewerHypervisor
	pv.ReviewerModel = v.Model
	pv.Critique = v.Critique
	pv.Decision = v.Decision
	if pv.Status == "submitted" || pv.Status == "in_review" {
		if strings.EqualFold(v.Decision, "APPROVE") {
			pv.Status = "approved"
		} else {
			pv.Status = "peer_rejected"
		}
	}
}

func (c *Collector) recordProposalResult(r *gitops.ProposalResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pv := c.getOrCreateProposalLocked(r.ProposalID, r.Timestamp)
	cp := *r
	pv.ResultObj = &cp
	pv.IncidentID = firstNonEmpty(pv.IncidentID, r.IncidentID)
	pv.Host = firstNonEmpty(pv.Host, r.Host)
	if len(r.Files) > 0 && len(pv.Files) == 0 {
		pv.Files = append([]string(nil), r.Files...)
	}
	pv.Status = r.Status
	pv.Reason = r.Reason
	pv.CommitSHA = r.CommitSHA
	if r.PeerReviewer != "" {
		pv.ReviewerHost = r.PeerReviewer
	}
}

func (c *Collector) runPrometheus(ctx context.Context) {
	c.pollPrometheus(ctx)
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			c.pollPrometheus(ctx)
		}
	}
}

func (c *Collector) pollPrometheus(ctx context.Context) {
	if strings.TrimSpace(c.cfg.PrometheusURL) == "" {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	qURL := fmt.Sprintf("%s/api/v1/query?query=%s", c.cfg.PrometheusURL, url.QueryEscape(`{__name__=~"rhizod_.*"}`))
	body, err := c.httpGet(pctx, qURL)
	if err != nil {
		c.mu.Lock()
		c.promData.connected = false
		c.mu.Unlock()
		return
	}
	ps, err := ParsePrometheusInstant(body)
	if err != nil {
		c.mu.Lock()
		c.promData.connected = false
		c.mu.Unlock()
		return
	}
	ps.connected = true

	now := time.Now().UTC()
	start := now.Add(-60 * time.Minute)
	ps.PFStates60m = c.queryPromRange(pctx, "rhizod_perimeter_pf_states", start, now, 120)
	ps.HealthyNodes60m = c.queryPromRange(pctx, "sum(rhizod_mesh_node_healthy)", start, now, 120)

	c.mu.Lock()
	c.promData = promState{
		connected:    ps.connected,
		units:        ps.units,
		apps:         ps.apps,
		wardens:      ps.wardens,
		perimeter:    ps.perimeter,
		pfStates60m:  ps.PFStates60m,
		healthy60m:   ps.HealthyNodes60m,
		nodeNATSConn: ps.nodeNATSConn,
		updateResult: ps.updateResult,
	}
	c.mu.Unlock()
}

func (c *Collector) queryPromRange(ctx context.Context, expr string, start, end time.Time, stepSec int) []SparkPoint {
	u := fmt.Sprintf("%s/api/v1/query_range?query=%s&start=%d&end=%d&step=%d",
		c.cfg.PrometheusURL, url.QueryEscape(expr), start.Unix(), end.Unix(), stepSec)
	body, err := c.httpGet(ctx, u)
	if err != nil {
		return nil
	}
	pts, err := ParsePrometheusRange(body)
	if err != nil {
		return nil
	}
	return pts
}

type parsedProm struct {
	connected       bool
	units           []UnitStatus
	apps            []AppStatus
	wardens         []WardenView
	perimeter       PerimeterView
	PFStates60m     []SparkPoint
	HealthyNodes60m []SparkPoint
	nodeNATSConn    map[string]bool
	updateResult    map[string]string
}

// ParsePrometheusInstant parses a Prometheus /api/v1/query response for rhizod_* metrics.
func ParsePrometheusInstant(body []byte) (parsedProm, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return parsedProm{}, err
	}
	if resp.Status != "success" {
		return parsedProm{}, fmt.Errorf("prometheus status=%s", resp.Status)
	}

	out := parsedProm{
		connected:    true,
		nodeNATSConn: make(map[string]bool),
		updateResult: make(map[string]string),
	}
	wardenMap := make(map[string]*WardenView)
	ociMap := make(map[string]*OCIAppStatus)
	repMap := make(map[string]*ReplicaContainerStatus)
	probeMap := make(map[string]map[string]*RecoveryProbeStatus)
	ifaceMap := make(map[string]bool)
	svcMap := make(map[string]bool)

	getWarden := func(host string) *WardenView {
		w, ok := wardenMap[host]
		if !ok {
			w = &WardenView{Host: host}
			wardenMap[host] = w
		}
		return w
	}

	for _, r := range resp.Data.Result {
		name := r.Metric["__name__"]
		inst := r.Metric["instance"]
		val := parsePromFloat(r.Value[1])

		switch name {
		case "rhizod_nats_connected":
			if inst != "" {
				out.nodeNATSConn[inst] = val >= 1
			}
		case "rhizod_unit_healthy":
			out.units = append(out.units, UnitStatus{
				Host:    inst,
				Unit:    r.Metric["unit"],
				Healthy: val >= 1,
			})
		case "rhizod_app_healthy":
			if app := r.Metric["app"]; app != "" {
				out.apps = append(out.apps, AppStatus{
					Host:    inst,
					App:     app,
					Healthy: val >= 1,
				})
			}
		case "rhizod_selfcare_update_result":
			if inst != "" && val >= 1 {
				if res := r.Metric["result"]; res != "" {
					out.updateResult[inst] = res
				}
			}
		case "rhizod_warden_up":
			getWarden(inst).Up = val >= 1
		case "rhizod_warden_nats_connected":
			getWarden(inst).NATSConnected = val >= 1
		case "rhizod_warden_zpool_healthy":
			getWarden(inst).ZPoolHealthy = val >= 1
		case "rhizod_warden_paused":
			getWarden(inst).Paused = val >= 1
		case "rhizod_warden_safe_island":
			getWarden(inst).SafeIsland = val >= 1
		case "rhizod_warden_armed_rollbacks":
			getWarden(inst).ArmedRollbacks = int(val)
		case "rhizod_warden_grants_total":
			getWarden(inst).GrantsTotal += val
		case "rhizod_warden_rollbacks_total":
			getWarden(inst).RollbacksTotal += val
		case "rhizod_warden_oci_running":
			app := firstNonEmpty(r.Metric["exported_instance"], r.Metric["oci_app"], r.Metric["name"])
			if app != "" {
				key := inst + "/" + app
				o, ok := ociMap[key]
				if !ok {
					o = &OCIAppStatus{Name: app, Hypervisor: inst}
					ociMap[key] = o
				}
				o.Running = val >= 1
			}
		case "rhizod_warden_oci_healthy":
			app := firstNonEmpty(r.Metric["exported_instance"], r.Metric["oci_app"], r.Metric["name"])
			if app != "" {
				key := inst + "/" + app
				o, ok := ociMap[key]
				if !ok {
					o = &OCIAppStatus{Name: app, Hypervisor: inst}
					ociMap[key] = o
				}
				o.Healthy = val >= 1
			}
		case "rhizod_warden_replica_running":
			rep := firstNonEmpty(r.Metric["exported_instance"], r.Metric["name"])
			if rep != "" {
				key := inst + "/" + rep
				rc, ok := repMap[key]
				if !ok {
					rc = &ReplicaContainerStatus{Name: rep, Hypervisor: inst}
					repMap[key] = rc
				}
				rc.Running = val >= 1
			}
		case "rhizod_warden_recovery_probe_result":
			guest := firstNonEmpty(r.Metric["exported_instance"], r.Metric["guest"], r.Metric["name"])
			if guest != "" {
				pm := probeMap[inst]
				if pm == nil {
					pm = make(map[string]*RecoveryProbeStatus)
					probeMap[inst] = pm
				}
				p := pm[guest]
				if p == nil {
					p = &RecoveryProbeStatus{Instance: guest}
					pm[guest] = p
				}
				p.OK = val >= 1
			}
		case "rhizod_warden_recovery_probe_timestamp_seconds":
			guest := firstNonEmpty(r.Metric["exported_instance"], r.Metric["guest"], r.Metric["name"])
			if guest != "" {
				pm := probeMap[inst]
				if pm == nil {
					pm = make(map[string]*RecoveryProbeStatus)
					probeMap[inst] = pm
				}
				p := pm[guest]
				if p == nil {
					p = &RecoveryProbeStatus{Instance: guest}
					pm[guest] = p
				}
				p.CheckedAt = val
			}
		case "rhizod_perimeter_up":
			out.perimeter.Available = true
			out.perimeter.Up = val >= 1
		case "rhizod_perimeter_nats_connected":
			out.perimeter.Available = true
			out.perimeter.NATSConnected = val >= 1
		case "rhizod_perimeter_pf_enabled":
			out.perimeter.Available = true
			out.perimeter.PFEnabled = val >= 1
		case "rhizod_perimeter_pf_known": // optional: older sensors do not have it
			out.perimeter.Available = true
			out.perimeter.PFUnknown = val < 1
		case "rhizod_perimeter_pf_states":
			out.perimeter.Available = true
			out.perimeter.PFStates = val
		case "rhizod_perimeter_dns_ok":
			out.perimeter.Available = true
			out.perimeter.DNSOK = val >= 1
		case "rhizod_perimeter_iface_up":
			out.perimeter.Available = true
			if iface := r.Metric["iface"]; iface != "" {
				ifaceMap[iface] = val >= 1
			}
		case "rhizod_perimeter_service_running":
			out.perimeter.Available = true
			if svc := r.Metric["service"]; svc != "" {
				svcMap[svc] = val >= 1
			}
		}
	}

	sort.Slice(out.units, func(i, j int) bool {
		if out.units[i].Host != out.units[j].Host {
			return out.units[i].Host < out.units[j].Host
		}
		return out.units[i].Unit < out.units[j].Unit
	})

	for _, o := range ociMap {
		getWarden(o.Hypervisor).OCIApps = append(getWarden(o.Hypervisor).OCIApps, *o)
	}
	for _, rc := range repMap {
		w := getWarden(rc.Hypervisor)
		w.Replicas = append(w.Replicas, *rc)
		if rc.Running {
			w.ReplicasRunning++
		}
	}
	for hv, pm := range probeMap {
		w := getWarden(hv)
		for _, p := range pm {
			w.RecoveryProbes = append(w.RecoveryProbes, *p)
		}
	}
	for _, w := range wardenMap {
		sort.Slice(w.OCIApps, func(i, j int) bool { return w.OCIApps[i].Name < w.OCIApps[j].Name })
		sort.Slice(w.Replicas, func(i, j int) bool { return w.Replicas[i].Name < w.Replicas[j].Name })
		sort.Slice(w.RecoveryProbes, func(i, j int) bool { return w.RecoveryProbes[i].Instance < w.RecoveryProbes[j].Instance })
		out.wardens = append(out.wardens, *w)
	}
	sort.Slice(out.wardens, func(i, j int) bool { return out.wardens[i].Host < out.wardens[j].Host })

	for iface, up := range ifaceMap {
		out.perimeter.Interfaces = append(out.perimeter.Interfaces, InterfaceStatus{Name: iface, Up: up})
	}
	sort.Slice(out.perimeter.Interfaces, func(i, j int) bool { return out.perimeter.Interfaces[i].Name < out.perimeter.Interfaces[j].Name })

	for svc, run := range svcMap {
		out.perimeter.Services = append(out.perimeter.Services, ServiceStatus{Name: svc, Running: run})
	}
	sort.Slice(out.perimeter.Services, func(i, j int) bool { return out.perimeter.Services[i].Name < out.perimeter.Services[j].Name })

	return out, nil
}

// ParsePrometheusRange parses a Prometheus /api/v1/query_range response into sparkline points.
func ParsePrometheusRange(body []byte) ([]SparkPoint, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Values [][2]any `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "success" || len(resp.Data.Result) == 0 {
		return nil, nil
	}
	vals := resp.Data.Result[0].Values
	pts := make([]SparkPoint, 0, len(vals))
	for _, pair := range vals {
		ts := int64(parsePromFloat(pair[0]))
		v := parsePromFloat(pair[1])
		pts = append(pts, SparkPoint{Timestamp: ts, Value: v})
	}
	return pts, nil
}

func parsePromFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	default:
		return 0
	}
}

func (c *Collector) runQdrant(ctx context.Context) {
	c.pollQdrant(ctx)
	tk := time.NewTicker(15 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			c.pollQdrant(ctx)
		}
	}
}

func (c *Collector) pollQdrant(ctx context.Context) {
	if strings.TrimSpace(c.cfg.QdrantURL) == "" {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	payload := []byte(`{"limit":250,"with_payload":true,"with_vector":false}`)
	u := fmt.Sprintf("%s/collections/%s/points/scroll", c.cfg.QdrantURL, url.PathEscape(c.cfg.QdrantCollection))
	req, err := http.NewRequestWithContext(qctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	var resp *http.Response
	if c.cfg.QdrantKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.QdrantKey)
	} else {
		err = memory.SetKey(req, c.cfg.QdrantKeyFile)
	}
	if err == nil {
		resp, err = c.http.Do(req)
	}
	if err != nil {
		c.mu.Lock()
		c.qdrantOK = false
		c.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		c.mu.Lock()
		c.qdrantOK = false
		c.mu.Unlock()
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return
	}
	abs, err := ParseQdrantScroll(body)
	if err != nil {
		c.mu.Lock()
		c.qdrantOK = false
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	c.antibodies = abs
	c.qdrantOK = true
	c.mu.Unlock()
}

// ParseQdrantScroll extracts and sorts memory.Antibody records newest-first from Qdrant scroll JSON.
func ParseQdrantScroll(body []byte) ([]memory.Antibody, error) {
	var parsed struct {
		Result struct {
			Points []struct {
				ID      any             `json:"id"`
				Payload memory.Antibody `json:"payload"`
			} `json:"points"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	out := make([]memory.Antibody, 0, len(parsed.Result.Points))
	for _, p := range parsed.Result.Points {
		ab := p.Payload
		if ab.ID == "" {
			ab.ID = fmt.Sprint(p.ID)
		}
		if ab.Outcome == "" {
			ab.Outcome = "unknown"
		}
		if ab.Status == "" {
			ab.Status = "legacy"
		}
		out = append(out, ab)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out, nil
}

func (c *Collector) httpGet(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned %s", rawURL, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

// Snapshot builds a consistent read-only point-in-time Snapshot of the entire mesh.
func (c *Collector) Snapshot() Snapshot {
	now := time.Now().UTC()
	c.mu.RLock()
	defer c.mu.RUnlock()

	// Build unit map by host from Prometheus.
	unitsByHost := make(map[string][]UnitStatus)
	for _, u := range c.promData.units {
		unitsByHost[u.Host] = append(unitsByHost[u.Host], u)
	}
	appsByHost := make(map[string][]AppStatus)
	for _, a := range c.promData.apps {
		appsByHost[a.Host] = append(appsByHost[a.Host], a)
	}

	inhibitedHosts := make(map[string]bool)
	for _, inh := range c.natsData.inhibits {
		inhibitedHosts[inh.OwnerHost] = true
	}

	// Track recent non-heartbeat events per host.
	lastEvByHost := make(map[string]StreamEvent)
	healingHosts := make(map[string]bool)
	recentCutoff := now.Add(-2 * time.Minute)
	for _, ev := range c.events {
		if ev.Host != "" {
			lastEvByHost[ev.Host] = ev
			if ev.Timestamp.After(recentCutoff) &&
				(ev.Action == "t2_started" || ev.Action == "reflex_restart" || ev.Kind == "symptom") {
				healingHosts[ev.Host] = true
			}
		}
	}

	nodes := make([]NodeView, 0, len(c.natsData.heartbeats))
	healthyNodes := 0
	safeIslandNodes := 0
	degradedReasons := make([]string, 0)

	for _, hb := range c.natsData.heartbeats {
		age := now.Sub(hb.Timestamp).Seconds()
		if age < 0 {
			age = 0
		}
		stale := age > heartbeatStaleSec
		cv := NodeView{
			Host:          hb.Host,
			Hypervisor:    hb.Hypervisor,
			Healthy:       hb.Healthy && !stale,
			Stale:         stale,
			SafeIsland:    hb.SafeIsland,
			Paused:        hb.Paused,
			AgeSeconds:    age,
			LastHeartbeat: hb.Timestamp,
			Units:         cloneStringMap(hb.Units),
			ActiveInhibit: inhibitedHosts[hb.Host],
			ActiveHealing: healingHosts[hb.Host],
			WatchedUnits:  unitsByHost[hb.Host],
			Apps:          appsByHost[hb.Host],
			Care:          hb.Care,
			UpdateResult:  c.promData.updateResult[hb.Host],
		}
		if ncVal, ok := c.promData.nodeNATSConn[hb.Host]; ok {
			b := ncVal
			cv.NATSConnected = &b
		}
		if lev, ok := lastEvByHost[hb.Host]; ok {
			t := lev.Timestamp
			cv.LastEventTime = &t
			cv.LastEventLabel = lev.Summary
		}
		if cv.Healthy {
			healthyNodes++
		} else if stale {
			degradedReasons = append(degradedReasons, hb.Host+" stale")
		} else {
			degradedReasons = append(degradedReasons, hb.Host+" unhealthy")
		}
		if hb.SafeIsland {
			safeIslandNodes++
			degradedReasons = append(degradedReasons, hb.Host+" safe island")
		}
		nodes = append(nodes, cv)
	}

	wardens := make([]WardenView, len(c.promData.wardens))
	armedRollbacks := 0
	for i, w := range c.promData.wardens {
		wardens[i] = w
		wardens[i].OCIApps = append([]OCIAppStatus(nil), w.OCIApps...)
		wardens[i].Replicas = append([]ReplicaContainerStatus(nil), w.Replicas...)
		armedRollbacks += w.ArmedRollbacks
		if w.SafeIsland {
			safeIslandNodes++
			degradedReasons = append(degradedReasons, w.Host+" warden safe island")
		}
	}

	if len(c.natsData.inhibits) > 0 {
		degradedReasons = append(degradedReasons, fmt.Sprintf("%d active inhibit(s)", len(c.natsData.inhibits)))
	}
	if armedRollbacks > 0 {
		degradedReasons = append(degradedReasons, fmt.Sprintf("%d armed rollback(s)", armedRollbacks))
	}

	// Copy proposals sorted newest-first.
	proposals := make([]ProposalView, 0, len(c.proposals))
	proposalsByInc := make(map[string]bool)
	mergedProposals := 0
	for _, pv := range c.proposals {
		proposals = append(proposals, *pv)
		if pv.IncidentID != "" && pv.Diff != "" {
			proposalsByInc[pv.IncidentID] = true
		}
		if pv.Status == "merged" {
			mergedProposals++
		}
	}
	sort.Slice(proposals, func(i, j int) bool {
		return proposals[i].UpdatedAt.After(proposals[j].UpdatedAt)
	})

	// Count Qdrant antibodies and index by incident ID.
	abByInc := make(map[string]bool)
	var abCurated, abVerified, abProvisional, abRelapsed, abRevoked, abLegacy int
	for _, ab := range c.antibodies {
		if ab.IncidentID != "" {
			abByInc[ab.IncidentID] = true
		}
		if ab.Source == memory.SourceCurated && ab.Status == "verified" && !ab.Revoked {
			abCurated++
		}
		if ab.Revoked || ab.Status == "revoked" {
			abRevoked++
			continue
		}
		switch ab.Status {
		case "verified":
			abVerified++
		case "provisional":
			abProvisional++
		case "relapsed":
			abRelapsed++
		default:
			abLegacy++
		}
	}

	// Build incident summaries sorted newest-first.
	incidents := make([]IncidentSummary, 0, len(c.incidents))
	activeInc := 0
	criticalInc := 0
	for _, th := range c.incidents {
		sum := c.summarizeIncidentLocked(th, proposalsByInc[th.id], abByInc[th.id])
		incidents = append(incidents, sum)
		if sum.Outcome == "in_progress" {
			activeInc++
		}
		if sum.Severity == "critical" {
			criticalInc++
		}
	}
	sort.Slice(incidents, func(i, j int) bool {
		return incidents[i].UpdatedAt.After(incidents[j].UpdatedAt)
	})

	// Event rate 60-minute series.
	eventRate := make([]SparkPoint, 0, 30)
	baseMin := now.Truncate(time.Minute).Add(-58 * time.Minute)
	for i := 0; i < 30; i++ {
		t0 := baseMin.Add(time.Duration(i*2) * time.Minute)
		t1 := t0.Add(time.Minute)
		count := c.eventMinutes[t0.Unix()] + c.eventMinutes[t1.Unix()]
		eventRate = append(eventRate, SparkPoint{
			Timestamp: t1.Unix(),
			Value:     float64(count),
		})
	}

	// Posture computation.
	posture := "autonomous"
	postureReason := "Quorum healthy, all nodes reporting"
	switch {
	case !c.natsData.connected:
		posture = "nats_offline"
		postureReason = firstNonEmpty(c.natsData.lastErr, "Not connected to NATS JetStream")
	case !c.natsData.quorum.OK:
		posture = "safe_island"
		postureReason = fmt.Sprintf("JetStream quorum lost (%d/%d online)", c.natsData.quorum.OnlineReplicas, c.natsData.quorum.ConfiguredReplicas)
	case c.natsData.pausedGlobal:
		posture = "paused"
		postureReason = firstNonEmpty(c.natsData.pauseReason, "Global kill-switch active")
	case len(degradedReasons) > 0:
		posture = "degraded"
		postureReason = strings.Join(degradedReasons, " · ")
	}

	// Copy recent events (newest last in stream order, return slice capped at 250 newest).
	recent := c.events
	if len(recent) > 250 {
		recent = recent[len(recent)-250:]
	}
	recentCopy := append([]StreamEvent(nil), recent...)

	return Snapshot{
		GeneratedAt: now,
		Build: BuildInfo{
			Version: c.cfg.Version,
			Commit:  c.cfg.Commit,
		},
		Links: ExternalLinks{
			Opik:    c.cfg.OpikUIURL,
			Grafana: c.cfg.GrafanaURL,
		},
		Expected:       ExpectedPeers{Brokers: c.cfg.Brokers, Hypervisors: c.cfg.Hypervisors},
		Posture:        posture,
		PostureReason:  postureReason,
		NATSConnected:  c.natsData.connected,
		NATSError:      c.natsData.lastErr,
		PromConnected:  c.promData.connected,
		QdrantOK:       c.qdrantOK,
		PausedGlobal:   c.natsData.pausedGlobal,
		PauseReason:    c.natsData.pauseReason,
		PauseUpdatedBy: c.natsData.pauseUpdatedBy,
		PausedHosts:    append([]PauseHostView(nil), c.natsData.pausedHosts...),
		Quorum:         c.natsData.quorum,
		Nodes:          nodes,
		Inhibits:       append([]protocol.Inhibit(nil), c.natsData.inhibits...),
		Leases:         append([]LeaseView(nil), c.natsData.leases...),
		Units:          append([]UnitStatus(nil), c.promData.units...),
		Wardens:        wardens,
		Perimeter:      c.promData.perimeter,
		Antibodies:     append([]memory.Antibody(nil), c.antibodies...),
		Proposals:      proposals,
		Incidents:      incidents,
		RecentEvents:   recentCopy,
		Sparklines: Sparklines{
			EventRate60m:    eventRate,
			PFStates60m:     append([]SparkPoint(nil), c.promData.pfStates60m...),
			HealthyNodes60m: append([]SparkPoint(nil), c.promData.healthy60m...),
		},
		Counts: SnapshotCounts{
			HealthyNodes:          healthyNodes,
			TotalNodes:            len(nodes),
			SafeIslandNodes:       safeIslandNodes,
			ActiveInhibits:        len(c.natsData.inhibits),
			ArmedRollbacks:        armedRollbacks,
			ActiveIncidents:       activeInc,
			CriticalIncidents:     criticalInc,
			AntibodiesTotal:       len(c.antibodies),
			AntibodiesCurated:     abCurated,
			AntibodiesVerified:    abVerified,
			AntibodiesProvisional: abProvisional,
			AntibodiesRelapsed:    abRelapsed,
			AntibodiesRevoked:     abRevoked,
			AntibodiesLegacy:      abLegacy,
			ProposalsTotal:        len(proposals),
			ProposalsMerged:       mergedProposals,
			EventsBuffered:        len(c.events),
		},
	}
}

// Incidents returns all coalesced incident summaries sorted newest-first.
func (c *Collector) Incidents() []IncidentSummary {
	return c.Snapshot().Incidents
}

// IncidentDetail returns the full timeline, linked proposals/diffs, and antibodies for an incident.
func (c *Collector) IncidentDetail(id string) (*IncidentDetail, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	th, ok := c.incidents[id]
	if !ok {
		return nil, false
	}

	var props []ProposalView
	hasDiff := false
	for _, pv := range c.proposals {
		if pv.IncidentID == id {
			props = append(props, *pv)
			if pv.Diff != "" {
				hasDiff = true
			}
		}
	}
	sort.Slice(props, func(i, j int) bool { return props[i].Timestamp.Before(props[j].Timestamp) })

	var abs []memory.Antibody
	for _, ab := range c.antibodies {
		if ab.IncidentID == id {
			abs = append(abs, ab)
		}
	}

	sum := c.summarizeIncidentLocked(th, hasDiff, len(abs) > 0)
	events := append([]StreamEvent(nil), th.events...)
	sort.Slice(events, func(i, j int) bool { return events[i].Timestamp.Before(events[j].Timestamp) })

	return &IncidentDetail{
		IncidentSummary: sum,
		Events:          events,
		Proposals:       props,
		Antibodies:      abs,
	}, true
}

func (c *Collector) summarizeIncidentLocked(th *incidentThread, hasDiff, hasAntibody bool) IncidentSummary {
	has := make(map[string]bool, len(th.events))
	var commitSHA string
	for _, ev := range th.events {
		if ev.Action != "" {
			has[ev.Action] = true
		}
		if ev.Kind == "recovered" {
			has["recovered"] = true
		}
		if ev.Kind == "result" && ev.Result == "merged" {
			has["proposal_merged"] = true
		}
		if ev.Kind == "result" && (ev.Result == "rejected" || ev.Result == "peer_rejected") {
			has["proposal_rejected"] = true
		}
	}
	undone, inPlace := false, false
	for _, pv := range c.proposals {
		if pv.IncidentID == th.id {
			undone = undone || pv.Status == "undone"
			inPlace = inPlace || pv.Status == "merged"
			if pv.Status == "merged" {
				has["proposal_merged"] = true
			}
			if pv.Status == "rejected" || pv.Status == "peer_rejected" {
				has["proposal_rejected"] = true
			}
			if pv.CommitSHA != "" && commitSHA == "" {
				commitSHA = pv.CommitSHA
			}
		}
	}

	outcome := "in_progress"
	switch {
	case undone && !inPlace:
		outcome = "undone"
	case has["proposal_merged"]:
		outcome = "merged"
	case has["warden_rollback"]:
		outcome = "rolled_back"
	case has["antibody_relapsed"]:
		outcome = "relapsed"
	case has["t2_failed"] || has["proposal_rejected"] || has["proposal_peer_rejected"]:
		outcome = "escalated"
	case has["antibody_verified"] || has["t2_fixed"] || has["reflex_ok"] || has["recovered"] || has["boot_verified"]:
		outcome = "healed"
	}

	severity := "info"
	switch outcome {
	case "rolled_back", "relapsed", "escalated":
		severity = "critical"
	case "in_progress":
		severity = "warning"
	}

	hosts := sortedKeys(th.hosts)
	units := sortedKeys(th.units)
	inhibited := sortedKeys(th.inhibited)

	target := firstNonEmpty(th.rootHost, "mesh")
	if len(hosts) > 0 && target == "mesh" {
		target = hosts[0]
	}
	if len(units) > 0 {
		target += "/" + units[0]
	}
	title := fmt.Sprintf("%s — %s", target, outcome)

	return IncidentSummary{
		IncidentID:     th.id,
		OpenedAt:       th.openedAt,
		UpdatedAt:      th.updatedAt,
		Outcome:        outcome,
		Severity:       severity,
		Title:          title,
		RootHost:       firstNonEmpty(th.rootHost, target),
		Hosts:          hosts,
		Units:          units,
		InhibitedHosts: inhibited,
		EventCount:     len(th.events),
		HasDiff:        hasDiff,
		HasAntibody:    hasAntibody,
		CommitSHA:      commitSHA,
		OpikTraceURL:   c.cfg.OpikUIURL,
	}
}

func classifyAuditSeverity(event, result string) string {
	lower := strings.ToLower(event + " " + result)
	switch {
	case strings.Contains(lower, "rollback"), strings.Contains(lower, "relapsed"), strings.Contains(lower, "failed"), strings.Contains(lower, "error"):
		return "err"
	case strings.Contains(lower, "inhibit"), strings.Contains(lower, "reject"), strings.Contains(lower, "denied"), strings.Contains(lower, "pause"), strings.Contains(lower, "safe_island"):
		return "warn"
	default:
		return "info"
	}
}

func formatAuditSummary(a protocol.AuditEvent) string {
	ev := firstNonEmpty(a.Event, a.Action, "audit")
	parts := []string{ev}
	if a.Unit != "" {
		parts = append(parts, a.Unit)
	}
	if a.Result != "" {
		parts = append(parts, "("+a.Result+")")
	}
	if a.Detail != "" && len(a.Detail) <= 96 {
		parts = append(parts, "— "+a.Detail)
	}
	return strings.Join(parts, " ")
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

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func shortID(id string) string {
	if len(id) <= 13 {
		return id
	}
	return id[:13]
}

func shortSHA(sha string) string {
	if len(sha) <= 7 {
		return sha
	}
	return sha[:7]
}
