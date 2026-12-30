package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// SetKey adds the API key in file to a request to Qdrant. It is read for each request, so that a new key needs no restart.
// As a bearer token, which Go does not pass on when Qdrant's address sends it to another host.
func SetKey(req *http.Request, file string) error {
	if file == "" {
		return nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("key of qdrant: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return fmt.Errorf("key of qdrant: %s is empty", file)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	return nil
}

// Config configures the Qdrant episodic antibody store and OpenAI-compatible embeddings endpoint.
type Config struct {
	Gate          *authority.Gate `yaml:"-"`
	Enabled       bool            `yaml:"enabled"`
	QdrantURL     string          `yaml:"qdrant_url"`      // e.g. http://127.0.0.1:6333
	QdrantKeyFile string          `yaml:"qdrant_key_file"` // file with the API key of Qdrant; empty: it asks for none
	Collection    string          `yaml:"collection"`      // e.g. rhizod_antibodies
	EmbedURL      string          `yaml:"embed_url"`       // e.g. http://127.0.0.1:11434/v1/embeddings
	EmbedModel    string          `yaml:"embed_model"`     // e.g. nomic-embed-text
	VectorSize    int             `yaml:"vector_size"`     // default 768
	TopK          int             `yaml:"top_k"`           // default 3
	MinScore      float64         `yaml:"min_score"`       // default 0.55
}

// Antibody represents a stored incident remedy ("cured") or anti-memory ("failed_attempt").
type Antibody struct {
	ID         string     `json:"id"`
	IncidentID string     `json:"incident_id"`
	Host       string     `json:"host"`
	Unit       string     `json:"unit"`
	ErrorSig   string     `json:"error_sig"`
	RootCause  string     `json:"root_cause,omitempty"`
	FixSummary string     `json:"fix_summary,omitempty"`
	Outcome    string     `json:"outcome"`          // cured | failed_attempt
	Status     string     `json:"status,omitempty"` // provisional | verified | relapsed
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	Model      string     `json:"model,omitempty"`
	Timestamp  time.Time  `json:"ts"`
}

// Hit is a scored similarity match returned by Recall.
type Hit struct {
	ID       string   `json:"id"`
	Score    float64  `json:"score"`
	Antibody Antibody `json:"antibody"`
}

// Client interacts with Qdrant and an OpenAI-compatible /v1/embeddings endpoint.
type Client struct {
	cfg  Config
	http *http.Client
}

// New creates a Client. Returns nil if cfg.Enabled is false or URLs are empty.
func New(cfg Config) *Client {
	if !cfg.Enabled || strings.TrimSpace(cfg.QdrantURL) == "" || strings.TrimSpace(cfg.EmbedURL) == "" {
		return nil
	}
	if cfg.Collection == "" {
		cfg.Collection = "rhizod_antibodies"
	}
	if cfg.VectorSize <= 0 {
		cfg.VectorSize = 768
	}
	if cfg.TopK <= 0 {
		cfg.TopK = 3
	}
	if cfg.MinScore <= 0 {
		cfg.MinScore = 0.55
	}
	cfg.QdrantURL = strings.TrimRight(cfg.QdrantURL, "/")
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: 8 * time.Second},
	}
}

// EnsureCollection idempotently creates the Qdrant collection with Cosine distance.
func (c *Client) EnsureCollection(ctx context.Context) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}

	if c == nil {
		return nil
	}
	body := map[string]any{
		"vectors": map[string]any{
			"size":     c.cfg.VectorSize,
			"distance": "Cosine",
		},
	}
	status, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/collections/%s", c.cfg.QdrantURL, c.cfg.Collection), body, nil)
	if err != nil && status != http.StatusConflict {
		return err
	}
	return nil
}

// Embed computes a dense embedding vector for text.
func (c *Client) Embed(ctx context.Context, text string) ([]float32, error) {
	if c == nil {
		return nil, fmt.Errorf("memory client disabled")
	}
	var out struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	payload := map[string]any{
		"model": c.cfg.EmbedModel,
		"input": text,
	}
	if _, err := c.doJSON(ctx, http.MethodPost, c.cfg.EmbedURL, payload, &out); err != nil {
		return nil, fmt.Errorf("embed: %w", err)
	}
	if len(out.Data) == 0 || len(out.Data[0].Embedding) == 0 {
		return nil, fmt.Errorf("embed returned empty vector")
	}
	return out.Data[0].Embedding, nil
}

// Store embeds and upserts an Antibody into Qdrant.
func (c *Client) Store(ctx context.Context, ab Antibody) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}

	if c == nil {
		return nil
	}
	if err := c.EnsureCollection(ctx); err != nil {
		return err
	}
	if ab.ID == "" {
		ab.ID = protocol.NewIncidentID()
	}
	if ab.Timestamp.IsZero() {
		ab.Timestamp = time.Now().UTC()
	}
	embedText := strings.TrimSpace(fmt.Sprintf("%s %s %s %s", ab.Unit, ab.ErrorSig, ab.RootCause, ab.FixSummary))
	vec, err := c.Embed(ctx, embedText)
	if err != nil {
		return err
	}
	reqBody := map[string]any{
		"points": []map[string]any{{
			"id":      ab.ID,
			"vector":  vec,
			"payload": ab,
		}},
	}
	_, err = c.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/collections/%s/points?wait=true", c.cfg.QdrantURL, c.cfg.Collection), reqBody, nil)
	return err
}

// UpdateStatus updates an existing antibody's outcome, durability status, and optional verified_at timestamp.
func (c *Client) UpdateStatus(ctx context.Context, pointID, outcome, status string, verifiedAt *time.Time) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}

	if c == nil || pointID == "" {
		return nil
	}
	payload := map[string]any{
		"outcome": outcome,
		"status":  status,
	}
	if verifiedAt != nil && !verifiedAt.IsZero() {
		payload["verified_at"] = verifiedAt.UTC()
	}
	reqBody := map[string]any{
		"points":  []string{pointID},
		"payload": payload,
	}
	_, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/payload?wait=true", c.cfg.QdrantURL, c.cfg.Collection), reqBody, nil)
	return err
}

// Recall embeds queryText and retrieves similar antibodies (both cured and failed_attempt).
func (c *Client) Recall(ctx context.Context, queryText string) ([]Hit, error) {
	if c == nil {
		return nil, nil
	}
	// Recall must not create a missing collection.
	vec, err := c.Embed(ctx, queryText)
	if err != nil {
		return nil, err
	}
	reqBody := map[string]any{
		"vector":          vec,
		"limit":           c.cfg.TopK,
		"with_payload":    true,
		"score_threshold": c.cfg.MinScore,
	}
	var resp struct {
		Result []struct {
			ID      any      `json:"id"`
			Score   float64  `json:"score"`
			Payload Antibody `json:"payload"`
		} `json:"result"`
	}
	if _, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/search", c.cfg.QdrantURL, c.cfg.Collection), reqBody, &resp); err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(resp.Result))
	for _, r := range resp.Result {
		hits = append(hits, Hit{
			ID:       fmt.Sprint(r.ID),
			Score:    r.Score,
			Antibody: r.Payload,
		})
	}
	return hits, nil
}

func (c *Client) doJSON(ctx context.Context, method, url string, body any, out any) (int, error) {
	var buf bytes.Reader
	var raw []byte
	var err error
	if body != nil {
		raw, err = redact.Default.Marshal("memory", body)
		if err != nil {
			return 0, err
		}
		buf = *bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, url, &buf)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// The service that makes the embeddings must not see the key.
	if url != c.cfg.EmbedURL {
		if err := SetKey(req, c.cfg.QdrantKeyFile); err != nil {
			return 0, err
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s returned %s", method, url, resp.Status)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}
