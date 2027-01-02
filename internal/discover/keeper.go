package discover

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"gopkg.in/yaml.v3"
)

const (
	peerFreshWindow = 5 * time.Minute
	maxHBAddrs      = 16
	maxHBListeners  = 32
	maxHBDeps       = 32
)

// Keeper maintains bounded longitudinal discovery state, resolves outbound edges against NATS peers,
// exports Prometheus metrics, and renders candidate YAML suggestions.
type Keeper struct {
	cfg      Config
	host     string
	managed  map[string]bool
	provides map[string][]string
	scanner  Scanner
	readOnly bool

	mu       sync.Mutex
	state    State
	lastScan time.Time
}

// SetReadOnly disables persisting state back to disk (used by CLI --live inspection).
func (k *Keeper) SetReadOnly(ro bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.readOnly = ro
	k.mu.Unlock()
}

// New constructs a Keeper for a running node. Returns nil when cfg.Enabled is false.
func New(cfg Config, host string, managed map[string]bool, provides map[string][]string, scanner Scanner) *Keeper {
	if !cfg.Enabled {
		return nil
	}
	return NewStandalone(cfg, host, managed, provides, scanner)
}

// NewStandalone constructs a Keeper regardless of cfg.Enabled (used by CLI `rhizod discover`).
func NewStandalone(cfg Config, host string, managed map[string]bool, provides map[string][]string, scanner Scanner) *Keeper {
	cfg.applyDefaults()
	if scanner == nil {
		scanner = NewScanner()
	}
	mCopy := make(map[string]bool, len(managed))
	for k, v := range managed {
		mCopy[k] = v
	}
	pCopy := make(map[string][]string, len(provides))
	for k, v := range provides {
		pCopy[k] = slices.Clone(v)
	}
	k := &Keeper{
		cfg:      cfg,
		host:     host,
		managed:  mCopy,
		provides: pCopy,
		scanner:  scanner,
		state:    State{Host: host},
	}
	k.load()
	return k
}

func (k *Keeper) load() {
	if k.cfg.StateFile == "" {
		return
	}
	data, err := os.ReadFile(k.cfg.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rhizod discover: read state %s: %v", k.cfg.StateFile, err)
		}
		return
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		log.Printf("rhizod discover: parse state %s: %v (starting fresh)", k.cfg.StateFile, err)
		return
	}
	if st.Host == "" {
		st.Host = k.host
	}
	k.state = st
}

func (k *Keeper) saveLocked() {
	if k.readOnly || k.cfg.StateFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(k.cfg.StateFile), 0o750); err != nil {
		log.Printf("rhizod discover: mkdir state dir: %v", err)
		return
	}
	data, err := json.MarshalIndent(k.state, "", "  ")
	if err != nil {
		return
	}
	if err := durable.Replace(k.cfg.StateFile, append(data, '\n'), 0o640); err != nil {
		log.Printf("rhizod discover: save state %s: %v", k.cfg.StateFile, err)
	}
}

// Due reports whether it is time for another discovery scan.
func (k *Keeper) Due(now time.Time) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.lastScan.IsZero() {
		return true
	}
	return now.Sub(k.lastScan) >= time.Duration(k.cfg.IntervalSec)*time.Second
}

// State returns a deep copy of the current discovery state.
func (k *Keeper) State() State {
	if k == nil {
		return State{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return cloneState(k.state)
}

func cloneState(s State) State {
	out := State{
		Host:      s.Host,
		ScannedAt: s.ScannedAt,
		Addresses: slices.Clone(s.Addresses),
		Services:  make([]Service, len(s.Services)),
		Edges:     make([]Edge, len(s.Edges)),
	}
	for i, svc := range s.Services {
		svc.Ports = slices.Clone(svc.Ports)
		svc.Provides = slices.Clone(svc.Provides)
		out.Services[i] = svc
	}
	for i, e := range s.Edges {
		e.PeerProvides = slices.Clone(e.PeerProvides)
		out.Edges[i] = e
	}
	return out
}

// Scan runs one read-only host scan, merges findings into longitudinal state,
// resolves outbound connections against live peer heartbeats, prunes expired entries, and persists.
func (k *Keeper) Scan(ctx context.Context, peers []protocol.Heartbeat, now time.Time) (State, error) {
	if k == nil {
		return State{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	raw, err := k.scanner.Scan(ctx)
	if err != nil {
		return State{}, err
	}

	peerByIP := buildPeerIndex(k.host, peers, now)

	k.mu.Lock()
	defer k.mu.Unlock()

	k.lastScan = now
	k.state.Host = k.host
	k.state.ScannedAt = now
	k.state.Addresses = slices.Clone(raw.Addresses)

	// Index existing services and edges for incremental updates.
	svcByKey := make(map[string]Service, len(k.state.Services))
	for _, s := range k.state.Services {
		svcByKey[s.Key] = s
	}
	edgeByKey := make(map[string]Edge, len(k.state.Edges))
	for _, e := range k.state.Edges {
		edgeByKey[e.Key] = e
	}

	// Collect services observed in this scan (group listeners by unit or unattributed port).
	seenServices := make(map[string]*Service)
	for _, unit := range raw.Units {
		if !k.allowUnit(unit) {
			continue
		}
		seenServices[unit] = &Service{
			Key:      unit,
			Unit:     unit,
			Managed:  k.managed[unit],
			Provides: slices.Clone(k.provides[unit]),
		}
	}
	for _, l := range raw.Listeners {
		if l.Unit != "" && !k.allowUnit(l.Unit) {
			continue
		}
		key := l.Unit
		if key == "" {
			key = fmt.Sprintf("port:%s:%d", l.Proto, l.Port)
		}
		svc, ok := seenServices[key]
		if !ok {
			svc = &Service{
				Key:      key,
				Unit:     l.Unit,
				Process:  l.Process,
				Managed:  l.Unit != "" && k.managed[l.Unit],
				Provides: slices.Clone(k.provides[l.Unit]),
			}
			seenServices[key] = svc
		}
		if svc.Process == "" && l.Process != "" {
			svc.Process = l.Process
		}
		lp := ListenPort{Proto: l.Proto, Addr: l.Addr, Port: l.Port, Loopback: l.Loopback}
		if !slices.Contains(svc.Ports, lp) {
			svc.Ports = append(svc.Ports, lp)
		}
	}

	for key, cur := range seenServices {
		slices.SortFunc(cur.Ports, func(a, b ListenPort) int {
			if c := cmp.Compare(a.Port, b.Port); c != 0 {
				return c
			}
			if c := cmp.Compare(a.Proto, b.Proto); c != 0 {
				return c
			}
			return cmp.Compare(a.Addr, b.Addr)
		})
		if prev, ok := svcByKey[key]; ok {
			cur.FirstSeen = prev.FirstSeen
			cur.Observations = prev.Observations + 1
			if cur.Process == "" {
				cur.Process = prev.Process
			}
		} else {
			cur.FirstSeen = now
			cur.Observations = 1
		}
		cur.LastSeen = now
		svcByKey[key] = *cur
	}

	// Merge observed outbound connections.
	seenEdges := make(map[string]RawOutbound, len(raw.Outbound))
	for _, ob := range raw.Outbound {
		if ob.LocalUnit != "" && !k.allowUnit(ob.LocalUnit) {
			continue
		}
		src := ob.LocalUnit
		if src == "" {
			src = ob.LocalProcess
		}
		if src == "" {
			src = "host"
		}
		key := fmt.Sprintf("%s|%s:%d", src, ob.RemoteIP, ob.RemotePort)
		seenEdges[key] = ob
	}

	for key, ob := range seenEdges {
		edge, ok := edgeByKey[key]
		if !ok {
			edge = Edge{
				Key:          key,
				LocalUnit:    ob.LocalUnit,
				LocalProcess: ob.LocalProcess,
				RemoteIP:     ob.RemoteIP,
				RemotePort:   ob.RemotePort,
				FirstSeen:    now,
			}
		}
		edge.LastSeen = now
		edge.Observations++
		if edge.LocalProcess == "" && ob.LocalProcess != "" {
			edge.LocalProcess = ob.LocalProcess
		}
		if resolved, found := resolvePeer(peerByIP, ob.RemoteIP, ob.RemotePort); found {
			edge.PeerHost = resolved.host
			edge.PeerUnit = resolved.unit
			edge.PeerProvides = resolved.provides
		}
		edge.Stable = edge.Observations >= k.cfg.PromoteAfterObservations
		edgeByKey[key] = edge
	}

	// Prune expired services and edges, then enforce hard entity caps.
	ttl := time.Duration(k.cfg.EdgeTTLHours) * time.Hour

	svcs := make([]Service, 0, len(svcByKey))
	for _, s := range svcByKey {
		if now.Sub(s.LastSeen) > ttl {
			continue
		}
		// Refresh managed/provides flags in case config changed.
		if s.Unit != "" {
			s.Managed = k.managed[s.Unit]
			s.Provides = slices.Clone(k.provides[s.Unit])
		}
		svcs = append(svcs, s)
	}
	if len(svcs) > k.cfg.MaxServices {
		slices.SortFunc(svcs, func(a, b Service) int {
			if a.Managed != b.Managed {
				if a.Managed {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.Observations, a.Observations); c != 0 {
				return c
			}
			return b.LastSeen.Compare(a.LastSeen)
		})
		svcs = svcs[:k.cfg.MaxServices]
	}
	slices.SortFunc(svcs, func(a, b Service) int { return cmp.Compare(a.Key, b.Key) })
	k.state.Services = svcs

	edges := make([]Edge, 0, len(edgeByKey))
	for _, e := range edgeByKey {
		if now.Sub(e.LastSeen) > ttl {
			continue
		}
		// Refresh peer resolution for surviving edges too when peers are present.
		if resolved, found := resolvePeer(peerByIP, e.RemoteIP, e.RemotePort); found {
			e.PeerHost = resolved.host
			e.PeerUnit = resolved.unit
			e.PeerProvides = resolved.provides
		}
		e.Stable = e.Observations >= k.cfg.PromoteAfterObservations
		edges = append(edges, e)
	}
	if len(edges) > k.cfg.MaxEdges {
		slices.SortFunc(edges, func(a, b Edge) int {
			aRes := a.PeerHost != ""
			bRes := b.PeerHost != ""
			if aRes != bRes {
				if aRes {
					return -1
				}
				return 1
			}
			if a.Stable != b.Stable {
				if a.Stable {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.Observations, a.Observations); c != 0 {
				return c
			}
			return b.LastSeen.Compare(a.LastSeen)
		})
		edges = edges[:k.cfg.MaxEdges]
	}
	slices.SortFunc(edges, func(a, b Edge) int { return cmp.Compare(a.Key, b.Key) })
	k.state.Edges = edges

	k.saveLocked()
	return cloneState(k.state), nil
}

func (k *Keeper) allowUnit(unit string) bool {
	if unit == "" {
		return true
	}
	if k.managed[unit] {
		return true
	}
	if len(k.cfg.IncludeUnits) > 0 && !matchAny(k.cfg.IncludeUnits, unit) {
		return false
	}
	if len(k.cfg.ExcludeUnits) > 0 && matchAny(k.cfg.ExcludeUnits, unit) {
		return false
	}
	return true
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, err := filepath.Match(p, name); err == nil && ok {
			return true
		}
	}
	return false
}

type peerEntry struct {
	host      string
	listeners map[uint16]protocol.Listener
}

type resolvedPeer struct {
	host     string
	unit     string
	provides []string
}

func buildPeerIndex(selfHost string, peers []protocol.Heartbeat, now time.Time) map[string]peerEntry {
	idx := make(map[string]peerEntry)
	for _, p := range peers {
		if p.Host == "" || p.Host == selfHost || p.Discovery == nil {
			continue
		}
		if !p.Timestamp.IsZero() && now.Sub(p.Timestamp) > peerFreshWindow {
			continue
		}
		lmap := make(map[uint16]protocol.Listener, len(p.Discovery.Listeners))
		for _, l := range p.Discovery.Listeners {
			// Prefer listeners that have unit/provides metadata if multiple share a port (tcp + tcp6).
			if existing, ok := lmap[l.Port]; !ok || (existing.Unit == "" && l.Unit != "") || (len(existing.Provides) == 0 && len(l.Provides) > 0) {
				lmap[l.Port] = l
			}
		}
		entry := peerEntry{host: p.Host, listeners: lmap}
		for _, ip := range p.Discovery.Addresses {
			if ip != "" {
				idx[ip] = entry
			}
		}
	}
	return idx
}

func resolvePeer(idx map[string]peerEntry, remoteIP string, remotePort uint16) (resolvedPeer, bool) {
	p, ok := idx[remoteIP]
	if !ok {
		return resolvedPeer{}, false
	}
	out := resolvedPeer{host: p.host}
	if l, ok := p.listeners[remotePort]; ok {
		out.unit = cmp.Or(l.Unit, l.Process)
		out.provides = slices.Clone(l.Provides)
	}
	return out, true
}

// Discovery returns the compact self-discovery summary suitable for gossiping in protocol.Heartbeat.
func (k *Keeper) Discovery() *protocol.Discovery {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.state.ScannedAt.IsZero() {
		return nil
	}
	addrs := slices.Clone(k.state.Addresses)
	if len(addrs) > maxHBAddrs {
		addrs = addrs[:maxHBAddrs]
	}

	var listeners []protocol.Listener
	seenPort := make(map[string]bool)
	for _, s := range k.state.Services {
		// Only advertise services seen in the most recent scan so stopped listeners drop quickly.
		if !s.LastSeen.Equal(k.state.ScannedAt) {
			continue
		}
		for _, p := range s.Ports {
			if p.Loopback {
				continue
			}
			pk := p.Proto + ":" + strconv.Itoa(int(p.Port))
			if seenPort[pk] {
				continue
			}
			seenPort[pk] = true
			listeners = append(listeners, protocol.Listener{
				Unit:     s.Unit,
				Process:  s.Process,
				Proto:    p.Proto,
				Port:     p.Port,
				Provides: slices.Clone(s.Provides),
			})
		}
	}
	slices.SortFunc(listeners, func(a, b protocol.Listener) int {
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return cmp.Compare(a.Proto, b.Proto)
	})
	if len(listeners) > maxHBListeners {
		listeners = listeners[:maxHBListeners]
	}

	deps := k.inferredUpstreamsLocked()
	if len(deps) > maxHBDeps {
		deps = deps[:maxHBDeps]
	}

	return &protocol.Discovery{
		Addresses:    addrs,
		Listeners:    listeners,
		InferredDeps: deps,
	}
}

// InferredUpstreams returns sorted, deduplicated upstream names for stable, peer-resolved edges.
func (k *Keeper) InferredUpstreams() []string {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.inferredUpstreamsLocked()
}

func (k *Keeper) inferredUpstreamsLocked() []string {
	var out []string
	seen := make(map[string]bool)
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, e := range k.state.Edges {
		if !e.Stable || e.PeerHost == "" {
			continue
		}
		if len(e.PeerProvides) > 0 {
			for _, p := range e.PeerProvides {
				add(p)
			}
			continue
		}
		add(fmt.Sprintf("%s:%d", e.PeerHost, e.RemotePort))
	}
	slices.Sort(out)
	return out
}

// Metrics formats Prometheus textfile metrics for discovery.
func (k *Keeper) Metrics(role string) string {
	if k == nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	var managed, unmanaged int
	for _, s := range k.state.Services {
		if s.Managed {
			managed++
		} else {
			unmanaged++
		}
	}
	counts := map[[2]bool]int{}
	for _, e := range k.state.Edges {
		counts[[2]bool{e.Stable, e.PeerHost != ""}]++
	}

	var b strings.Builder
	b.WriteString("# HELP rhizod_discovered_services Number of locally discovered services tracked by passive discovery.\n")
	b.WriteString("# TYPE rhizod_discovered_services gauge\n")
	fmt.Fprintf(&b, "rhizod_discovered_services{role=%q,managed=\"true\"} %d\n", role, managed)
	fmt.Fprintf(&b, "rhizod_discovered_services{role=%q,managed=\"false\"} %d\n", role, unmanaged)

	b.WriteString("# HELP rhizod_discovered_edges Number of passively observed outbound dependency edges.\n")
	b.WriteString("# TYPE rhizod_discovered_edges gauge\n")
	for _, stable := range []bool{true, false} {
		for _, resolved := range []bool{true, false} {
			fmt.Fprintf(&b, "rhizod_discovered_edges{role=%q,stable=%q,resolved=%q} %d\n",
				role, strconv.FormatBool(stable), strconv.FormatBool(resolved), counts[[2]bool{stable, resolved}])
		}
	}

	b.WriteString("# HELP rhizod_discovery_last_scan_timestamp_seconds Unix timestamp of the last passive discovery scan.\n")
	b.WriteString("# TYPE rhizod_discovery_last_scan_timestamp_seconds gauge\n")
	ts := float64(0)
	if !k.state.ScannedAt.IsZero() {
		ts = float64(k.state.ScannedAt.Unix())
	}
	fmt.Fprintf(&b, "rhizod_discovery_last_scan_timestamp_seconds{role=%q} %.0f\n", role, ts)
	return b.String()
}

// Text renders a human-readable summary of discovered services and inferred edges.
func (k *Keeper) Text() string {
	if k == nil {
		return "discovery disabled\n"
	}
	st := k.State()
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s\n", cmp.Or(st.Host, "(unknown)"))
	if st.ScannedAt.IsZero() {
		b.WriteString("Last scan: never\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Last scan: %s\n", st.ScannedAt.Local().Format(time.DateTime))
	if len(st.Addresses) > 0 {
		fmt.Fprintf(&b, "Addresses: %s\n", strings.Join(st.Addresses, ", "))
	}

	fmt.Fprintf(&b, "\nServices (%d):\n", len(st.Services))
	if len(st.Services) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, s := range st.Services {
		tag := "unmanaged"
		if s.Managed {
			tag = "managed"
		}
		var ports []string
		for _, p := range s.Ports {
			scope := ""
			if p.Loopback {
				scope = " (loopback)"
			}
			ports = append(ports, fmt.Sprintf("%s/%d%s", p.Proto, p.Port, scope))
		}
		portStr := ""
		if len(ports) > 0 {
			portStr = " ports=[" + strings.Join(ports, ", ") + "]"
		}
		procStr := ""
		if s.Process != "" && s.Unit != "" {
			procStr = " proc=" + s.Process
		}
		fmt.Fprintf(&b, "  - %s [%s obs=%d]%s%s\n", s.Key, tag, s.Observations, procStr, portStr)
	}

	fmt.Fprintf(&b, "\nOutbound Edges (%d):\n", len(st.Edges))
	if len(st.Edges) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, e := range st.Edges {
		src := cmp.Or(e.LocalUnit, e.LocalProcess, "host")
		dst := fmt.Sprintf("%s:%d", e.RemoteIP, e.RemotePort)
		if e.PeerHost != "" {
			target := e.PeerHost
			if len(e.PeerProvides) > 0 {
				target += " provides=" + strings.Join(e.PeerProvides, ",")
			} else if e.PeerUnit != "" {
				target += " unit=" + e.PeerUnit
			}
			dst += " -> " + target
		}
		stability := "provisional"
		if e.Stable {
			stability = "stable"
		}
		fmt.Fprintf(&b, "  - %s -> %s [%s obs=%d]\n", src, dst, stability, e.Observations)
	}

	if up := k.InferredUpstreams(); len(up) > 0 {
		fmt.Fprintf(&b, "\nStable Inferred Upstreams: %s\n", strings.Join(up, ", "))
	}
	return b.String()
}

// SuggestUnitsYAML renders candidate rhizod.yaml unit entries (with observe: true)
// for unmanaged systemd services that either listen on a socket or reached stability.
func (k *Keeper) SuggestUnitsYAML() string {
	if k == nil {
		return ""
	}
	st := k.State()
	type suggestedUnit struct {
		Name    string `yaml:"name"`
		Observe bool   `yaml:"observe"`
	}
	var units []suggestedUnit
	for _, s := range st.Services {
		if s.Managed || s.Unit == "" {
			continue
		}
		if len(s.Ports) == 0 && s.Observations < k.cfg.PromoteAfterObservations {
			continue
		}
		units = append(units, suggestedUnit{Name: s.Unit, Observe: true})
	}
	if len(units) == 0 {
		return ""
	}
	out, err := yaml.Marshal(map[string]any{"units": units})
	if err != nil {
		return ""
	}
	return string(out)
}

// SuggestDependenciesYAML renders candidate rhizod_dependencies.yaml entries for stable
// peer-resolved edges that are not already present in existingUpstreams.
func (k *Keeper) SuggestDependenciesYAML(existingUpstreams []string) string {
	if k == nil {
		return ""
	}
	st := k.State()
	known := make(map[string]bool, len(existingUpstreams))
	for _, u := range existingUpstreams {
		known[u] = true
	}
	type depSuggestion struct {
		Upstream   string   `yaml:"upstream"`
		Owner      string   `yaml:"owner"`
		Kind       string   `yaml:"kind"`
		Dependents []string `yaml:"dependents"`
	}
	seen := make(map[string]bool)
	var deps []depSuggestion
	for _, e := range st.Edges {
		if !e.Stable || e.PeerHost == "" {
			continue
		}
		names := e.PeerProvides
		if len(names) == 0 {
			names = []string{fmt.Sprintf("%s:%d", e.PeerHost, e.RemotePort)}
		}
		for _, name := range names {
			if known[name] || seen[name] {
				continue
			}
			seen[name] = true
			deps = append(deps, depSuggestion{
				Upstream:   name,
				Owner:      e.PeerHost,
				Kind:       "discovered",
				Dependents: []string{st.Host},
			})
		}
	}
	if len(deps) == 0 {
		return ""
	}
	out, err := yaml.Marshal(map[string]any{"dependencies": deps})
	if err != nil {
		return ""
	}
	return string(out)
}
