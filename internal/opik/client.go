package opik

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// Config configures the Opik REST tracing client.
type Config struct {
	URL     string `yaml:"url"`     // e.g. https://opik.example.com/api
	Project string `yaml:"project"` // e.g. rhizod-mesh
	CAFile  string `yaml:"ca_file,omitempty"`
}

// Trace mirrors Opik's POST /api/v1/private/traces schema.
type Trace struct {
	ID          string         `json:"id"`
	ProjectName string         `json:"project_name"`
	Name        string         `json:"name"`
	StartTime   time.Time      `json:"start_time"`
	EndTime     *time.Time     `json:"end_time,omitempty"`
	Input       map[string]any `json:"input,omitempty"`
	Output      map[string]any `json:"output,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
}

// Span mirrors Opik's POST /api/v1/private/spans schema.
type Span struct {
	ID                 string         `json:"id"`
	TraceID            string         `json:"trace_id"`
	ParentSpanID       string         `json:"parent_span_id,omitempty"`
	ProjectName        string         `json:"project_name"`
	Name               string         `json:"name"`
	Type               string         `json:"type"` // general | tool | llm | guardrail
	Model              string         `json:"model,omitempty"`
	Provider           string         `json:"provider,omitempty"`
	StartTime          time.Time      `json:"start_time"`
	EndTime            *time.Time     `json:"end_time,omitempty"`
	Input              map[string]any `json:"input,omitempty"`
	Output             map[string]any `json:"output,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
	Usage              map[string]int `json:"usage,omitempty"`
	TotalEstimatedCost *float64       `json:"total_estimated_cost,omitempty"`
}

// Client sends best-effort traces and spans to Opik over HTTP/HTTPS.
// A nil Client or empty URL is a safe no-op.
type Client struct {
	baseURL string
	project string
	http    *http.Client
}

// NewUUIDv7 returns a new RFC 9562 UUIDv7 identifier compatible with Opik trace/span IDs.
func NewUUIDv7() string { return protocol.NewIncidentID() }

// New creates an Opik Client. If cfg.URL is empty, returns nil (tracing disabled).
func New(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if base == "" {
		return nil, nil
	}
	project := cfg.Project
	if project == "" {
		project = "rhizod-mesh"
	}
	tr := &http.Transport{}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read opik ca_file %s: %w", cfg.CAFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("parse opik ca_file %s", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	return &Client{
		baseURL: base,
		project: project,
		http:    &http.Client{Timeout: 5 * time.Second, Transport: tr},
	}, nil
}

// Project returns the configured Opik project name.
func (c *Client) Project() string {
	if c == nil {
		return ""
	}
	return c.project
}

// CreateTrace sends a trace to Opik (best-effort; logs errors without failing the caller).
func (c *Client) CreateTrace(ctx context.Context, t Trace) {
	if c == nil {
		return
	}
	if t.ID == "" {
		t.ID = NewUUIDv7()
	}
	if t.ProjectName == "" {
		t.ProjectName = c.project
	}
	if t.StartTime.IsZero() {
		t.StartTime = time.Now().UTC()
	}
	if err := c.post(ctx, "/v1/private/traces", t); err != nil {
		log.Printf("rhizod opik: CreateTrace(%s) failed: %v", t.ID, err)
	}
}

// CreateSpan sends a span to Opik (best-effort; logs errors without failing the caller).
func (c *Client) CreateSpan(ctx context.Context, s Span) {
	if c == nil {
		return
	}
	if s.ID == "" {
		s.ID = NewUUIDv7()
	}
	if s.ProjectName == "" {
		s.ProjectName = c.project
	}
	if s.Type == "" {
		s.Type = "general"
	}
	if s.StartTime.IsZero() {
		s.StartTime = time.Now().UTC()
	}
	if err := c.post(ctx, "/v1/private/spans", s); err != nil {
		log.Printf("rhizod opik: CreateSpan(%s, trace=%s) failed: %v", s.Name, s.TraceID, err)
	}
}

func (c *Client) post(ctx context.Context, path string, body any) error {
	data, err := redact.Default.Marshal("opik", body)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("POST %s returned %s", path, resp.Status)
	}
	return nil
}
