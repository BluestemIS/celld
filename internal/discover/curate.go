package discover

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// CuratedService annotates one discovered unmanaged service with a deterministic
// category, blast-radius estimate, and optional advisory LLM rationale.
type CuratedService struct {
	Key          string   `json:"key"`
	Unit         string   `json:"unit,omitempty"`
	Process      string   `json:"process,omitempty"`
	Ports        []uint16 `json:"ports,omitempty"`
	Public       bool     `json:"public"`
	Category     string   `json:"category"`     // database | messaging | proxy | auth | storage | observability | web | runtime | system | unknown
	BlastRadius  string   `json:"blast_radius"` // low | medium | high
	InboundPeers []string `json:"inbound_peers,omitempty"`
	ObserveOnly  bool     `json:"observe_only"`
	Rationale    string   `json:"rationale,omitempty"`
}

// CuratedEdge annotates one stable peer-resolved outbound dependency edge.
type CuratedEdge struct {
	LocalUnit   string `json:"local_unit,omitempty"`
	PeerHost    string `json:"peer_host"`
	PeerUnit    string `json:"peer_unit,omitempty"`
	RemotePort  uint16 `json:"remote_port"`
	Category    string `json:"category"`
	BlastRadius string `json:"blast_radius"`
	AlreadySet  bool   `json:"already_set,omitempty"`
}

// CurationReport summarizes deterministic (and optionally LLM-annotated) curation
// findings for a host's discovered services and inferred dependencies.
type CurationReport struct {
	Host         string           `json:"host"`
	GeneratedAt  time.Time        `json:"generated_at"`
	Services     []CuratedService `json:"services,omitempty"`
	Edges        []CuratedEdge    `json:"edges,omitempty"`
	LLMModel     string           `json:"llm_model,omitempty"`
	LLMSummary   string           `json:"llm_summary,omitempty"`
	AnnotatedYML string           `json:"annotated_yaml,omitempty"`
}

// Curate classifies unmanaged discovered services, computes blast radius from
// category, exposure, and peer heartbeats, and annotates stable inferred edges.
// It is strictly read-only and always marks suggested units observe_only: true.
func Curate(st State, peers []protocol.Heartbeat, managed map[string]bool, existingUpstreams []string) CurationReport {
	rep := CurationReport{
		Host:        st.Host,
		GeneratedAt: time.Now().UTC(),
	}

	existing := make(map[string]bool, len(existingUpstreams))
	for _, u := range existingUpstreams {
		existing[strings.ToLower(strings.TrimSpace(u))] = true
	}

	// Build inbound peer map from peers whose inferred_deps mention this host.
	inbound := inboundPeersForHost(st.Host, peers)

	for _, svc := range st.Services {
		if svc.Managed || (svc.Unit != "" && managed[svc.Unit]) {
			continue
		}
		var ports []uint16
		public := false
		for _, p := range svc.Ports {
			ports = append(ports, p.Port)
			if !p.Loopback {
				public = true
			}
		}
		slices.Sort(ports)
		ports = slices.Compact(ports)

		cat := classifyService(svc.Unit, svc.Process, ports)
		var svcInbound []string
		if public {
			svcInbound = slices.Clone(inbound)
		}
		blast := scoreBlastRadius(cat, public, len(svcInbound))

		rep.Services = append(rep.Services, CuratedService{
			Key:          svc.Key,
			Unit:         svc.Unit,
			Process:      svc.Process,
			Ports:        ports,
			Public:       public,
			Category:     cat,
			BlastRadius:  blast,
			InboundPeers: svcInbound,
			ObserveOnly:  true,
		})
	}

	slices.SortFunc(rep.Services, func(a, b CuratedService) int {
		if c := cmp.Compare(blastRank(b.BlastRadius), blastRank(a.BlastRadius)); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})

	for _, e := range st.Edges {
		if !e.Stable || e.PeerHost == "" {
			continue
		}
		cat := classifyService(e.PeerUnit, "", []uint16{e.RemotePort})
		blast := scoreBlastRadius(cat, true, 1)
		target := e.PeerHost
		if e.PeerUnit != "" {
			target = e.PeerHost + ":" + e.PeerUnit
		}
		already := existing[strings.ToLower(e.PeerHost)] || existing[strings.ToLower(target)]
		rep.Edges = append(rep.Edges, CuratedEdge{
			LocalUnit:   e.LocalUnit,
			PeerHost:    e.PeerHost,
			PeerUnit:    e.PeerUnit,
			RemotePort:  e.RemotePort,
			Category:    cat,
			BlastRadius: blast,
			AlreadySet:  already,
		})
	}

	slices.SortFunc(rep.Edges, func(a, b CuratedEdge) int {
		if c := cmp.Compare(blastRank(b.BlastRadius), blastRank(a.BlastRadius)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.PeerHost, b.PeerHost); c != 0 {
			return c
		}
		return cmp.Compare(a.RemotePort, b.RemotePort)
	})

	rep.AnnotatedYML = rep.FormatYAML()
	return rep
}

// FormatYAML renders an annotated, observe-only YAML draft for unmanaged services
// and newly inferred stable dependencies.
func (r CurationReport) FormatYAML() string {
	var b strings.Builder
	if r.LLMSummary != "" {
		for _, line := range strings.Split(strings.TrimSpace(r.LLMSummary), "\n") {
			fmt.Fprintf(&b, "# AI note: %s\n", strings.TrimSpace(line))
		}
		b.WriteByte('\n')
	}
	if len(r.Services) > 0 {
		b.WriteString("# Curated unmanaged services (observe-only drafts):\n")
		b.WriteString("units:\n")
		for _, s := range r.Services {
			name := s.Unit
			if name == "" {
				name = s.Key
			}
			fmt.Fprintf(&b, "  # category=%s blast_radius=%s public=%v inbound_peers=%d\n",
				s.Category, s.BlastRadius, s.Public, len(s.InboundPeers))
			if s.Rationale != "" {
				fmt.Fprintf(&b, "  # note: %s\n", strings.ReplaceAll(strings.TrimSpace(s.Rationale), "\n", " "))
			}
			fmt.Fprintf(&b, "  - name: %q\n", name)
			b.WriteString("    observe: true\n")
		}
	}
	var newEdges []CuratedEdge
	for _, e := range r.Edges {
		if !e.AlreadySet {
			newEdges = append(newEdges, e)
		}
	}
	if len(newEdges) > 0 {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("# Curated stable inferred dependencies (not yet in dependencies file):\n")
		b.WriteString("inferred_upstreams:\n")
		for _, e := range newEdges {
			fmt.Fprintf(&b, "  # category=%s blast_radius=%s local_unit=%s port=%d\n",
				e.Category, e.BlastRadius, e.LocalUnit, e.RemotePort)
			if e.PeerUnit != "" {
				fmt.Fprintf(&b, "  - %q\n", e.PeerHost+":"+e.PeerUnit)
			} else {
				fmt.Fprintf(&b, "  - %q\n", e.PeerHost)
			}
		}
	}
	return b.String()
}

// Text returns a concise human-readable summary of the curation report.
func (r CurationReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Discovery Curation for %s\n", r.Host)
	if r.LLMSummary != "" {
		fmt.Fprintf(&b, "AI Summary (%s): %s\n", r.LLMModel, strings.TrimSpace(r.LLMSummary))
	}
	fmt.Fprintf(&b, "\nUnmanaged Services (%d):\n", len(r.Services))
	if len(r.Services) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, s := range r.Services {
		name := s.Unit
		if name == "" {
			name = s.Key
		}
		fmt.Fprintf(&b, "  - %-32s cat=%-13s blast=%-6s public=%-5v ports=%v\n",
			name, s.Category, s.BlastRadius, s.Public, s.Ports)
	}
	fmt.Fprintf(&b, "\nStable Inferred Edges (%d):\n", len(r.Edges))
	if len(r.Edges) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, e := range r.Edges {
		status := "new"
		if e.AlreadySet {
			status = "configured"
		}
		fmt.Fprintf(&b, "  - %-20s -> %-20s:%-5d cat=%-13s blast=%-6s (%s)\n",
			e.LocalUnit, e.PeerHost, e.RemotePort, e.Category, e.BlastRadius, status)
	}
	return b.String()
}

// AnnotateWithLLM asks an OpenAI-compatible chat completions endpoint (zero tools,
// strictly redacted JSON input) for a brief advisory summary of the curation report.
// On any failure or empty URL, it returns the original report unchanged alongside the error.
func AnnotateWithLLM(ctx context.Context, baseURL, model string, rep CurationReport) (CurationReport, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return rep, fmt.Errorf("local_base_url is not configured")
	}
	if model == "" || model == "auto" {
		model = "default"
	}
	endpoint := base
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	payloadJSON, err := redact.Default.Marshal("discover_curate", map[string]any{
		"host":     rep.Host,
		"services": rep.Services,
		"edges":    rep.Edges,
	})
	if err != nil {
		return rep, err
	}

	reqBody := map[string]any{
		"model":       model,
		"temperature": 0.1,
		"max_tokens":  300,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "You are a read-only Linux ops advisor. Summarize the highest blast-radius unmanaged services and inferred dependencies in 2-4 concise sentences. Never suggest disabling security controls or auto-enforcing changes.",
			},
			{
				"role":    "user",
				"content": string(payloadJSON),
			},
		},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return rep, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return rep, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return rep, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return rep, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return rep, fmt.Errorf("llm status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return rep, err
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return rep, fmt.Errorf("llm returned empty summary")
	}
	rep.LLMModel = parsed.Model
	if rep.LLMModel == "" {
		rep.LLMModel = model
	}
	rep.LLMSummary = strings.TrimSpace(parsed.Choices[0].Message.Content)
	rep.AnnotatedYML = rep.FormatYAML()
	return rep, nil
}

func inboundPeersForHost(host string, peers []protocol.Heartbeat) []string {
	if host == "" {
		return nil
	}
	prefix := strings.ToLower(host)
	seen := make(map[string]bool)
	for _, p := range peers {
		if p.Host == "" || p.Host == host || p.Discovery == nil {
			continue
		}
		for _, dep := range p.Discovery.InferredDeps {
			d := strings.ToLower(dep)
			if d == prefix || strings.HasPrefix(d, prefix+":") {
				seen[p.Host] = true
				break
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

func classifyService(unit, process string, ports []uint16) string {
	s := strings.ToLower(unit + " " + process)
	switch {
	case containsAny(s, "postgres", "mysql", "mariadb", "node-db", "redis", "mongo", "sqlite", "qdrant", "etcd", "cockroach"):
		return "database"
	case containsAny(s, "nats", "kafka", "rabbit", "mqtt", "mosquitto", "pulsar"):
		return "messaging"
	case containsAny(s, "caddy", "nginx", "haproxy", "traefik", "envoy", "squid", "proxy"):
		return "proxy"
	case containsAny(s, "vault", "keycloak", "authelia", "ldap", "sssd", "oauth", "step-ca", "certbot", "sshd"):
		return "auth"
	case containsAny(s, "minio", "ceph", "nfs", "samba", "smbd", "restic", "borg", "zfs"):
		return "storage"
	case containsAny(s, "prometheus", "grafana", "loki", "tempo", "alertmanager", "exporter", "vector", "otel", "zeek", "opik"):
		return "observability"
	case containsAny(s, "docker", "containerd", "podman", "incus", "qemu", "libvirt"):
		return "runtime"
	case containsAny(s, "systemd", "dbus", "chrony", "ntpd", "unbound", "dnsmasq", "resolved", "journald", "postfix"):
		return "system"
	}
	for _, p := range ports {
		switch p {
		case 5432, 3306, 6379, 8123, 9000, 6333, 27017, 2379:
			return "database"
		case 4222, 9092, 5672, 1883:
			return "messaging"
		case 80, 443, 8080, 8443:
			return "web"
		case 9090, 3000, 3100, 9100, 9093:
			return "observability"
		case 22, 389, 636, 8200:
			return "auth"
		case 53, 123:
			return "system"
		}
	}
	return "unknown"
}

func scoreBlastRadius(category string, public bool, inboundPeers int) string {
	switch category {
	case "database", "messaging", "proxy", "auth", "storage":
		if public || inboundPeers > 0 {
			return "high"
		}
		return "medium"
	case "runtime", "web", "observability":
		if inboundPeers >= 2 {
			return "high"
		}
		if public || inboundPeers == 1 {
			return "medium"
		}
		return "low"
	default:
		if inboundPeers >= 2 {
			return "medium"
		}
		return "low"
	}
}

func blastRank(level string) int {
	switch level {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
