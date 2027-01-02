package discover

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

func TestCurateServicesAndEdges(t *testing.T) {
	st := State{
		Host:      "db1",
		ScannedAt: time.Now().UTC(),
		Services: []Service{
			{
				Key:     "postgresql.service",
				Unit:    "postgresql.service",
				Process: "postgres",
				Ports:   []ListenPort{{Proto: "tcp", Addr: "0.0.0.0", Port: 5432, Loopback: false}},
			},
			{
				Key:     "node_exporter.service",
				Unit:    "node_exporter.service",
				Process: "node_exporter",
				Ports:   []ListenPort{{Proto: "tcp", Addr: "127.0.0.1", Port: 9100, Loopback: true}},
			},
			{
				Key:     "managed.service",
				Unit:    "managed.service",
				Managed: true,
			},
		},
		Edges: []Edge{
			{
				Key:        "app|10.0.0.2:4222",
				LocalUnit:  "app.service",
				RemoteIP:   "10.0.0.2",
				RemotePort: 4222,
				PeerHost:   "broker1",
				PeerUnit:   "rhizod.service",
				Stable:     true,
			},
			{
				Key:        "app|10.0.0.3:5432",
				LocalUnit:  "app.service",
				RemoteIP:   "10.0.0.3",
				RemotePort: 5432,
				PeerHost:   "db2",
				Stable:     false,
			},
		},
	}
	peers := []protocol.Heartbeat{
		{Host: "app1", Discovery: &protocol.Discovery{InferredDeps: []string{"db1:5432"}}},
	}

	rep := Curate(st, peers, map[string]bool{"managed.service": true}, []string{"broker1:rhizod.service"})
	if len(rep.Services) != 2 {
		t.Fatalf("expected 2 unmanaged services, got %+v", rep.Services)
	}
	// Sorted by blast radius descending -> database (high) before exporter (low).
	if rep.Services[0].Unit != "postgresql.service" || rep.Services[0].Category != "database" || rep.Services[0].BlastRadius != "high" || !rep.Services[0].ObserveOnly {
		t.Fatalf("unexpected top service: %+v", rep.Services[0])
	}
	if len(rep.Services[0].InboundPeers) != 1 || rep.Services[0].InboundPeers[0] != "app1" {
		t.Fatalf("expected inbound peer app1, got %+v", rep.Services[0].InboundPeers)
	}
	if rep.Services[1].Unit != "node_exporter.service" || rep.Services[1].Category != "observability" || rep.Services[1].BlastRadius != "low" {
		t.Fatalf("unexpected second service: %+v", rep.Services[1])
	}
	if len(rep.Edges) != 1 || !rep.Edges[0].AlreadySet || rep.Edges[0].Category != "messaging" {
		t.Fatalf("unexpected edges: %+v", rep.Edges)
	}
	if !strings.Contains(rep.AnnotatedYML, "observe: true") || !strings.Contains(rep.AnnotatedYML, "blast_radius=high") {
		t.Fatalf("unexpected YAML:\n%s", rep.AnnotatedYML)
	}
}

func TestAnnotateWithLLM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test-model",
			"choices": []map[string]any{
				{"message": map[string]string{"content": "postgresql.service has the highest blast radius; add it in observe mode first."}},
			},
		})
	}))
	defer srv.Close()

	rep := CurationReport{
		Host:     "db1",
		Services: []CuratedService{{Key: "postgresql.service", Unit: "postgresql.service", Category: "database", BlastRadius: "high", ObserveOnly: true}},
	}
	got, err := AnnotateWithLLM(context.Background(), srv.URL+"/v1", "auto", rep)
	if err != nil {
		t.Fatalf("AnnotateWithLLM failed: %v", err)
	}
	if got.LLMModel != "test-model" || !strings.Contains(got.LLMSummary, "postgresql.service") {
		t.Fatalf("unexpected annotated report: %+v", got)
	}
	if !strings.Contains(got.AnnotatedYML, "# AI note:") {
		t.Fatalf("expected AI note in YAML:\n%s", got.AnnotatedYML)
	}
}
