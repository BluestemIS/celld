package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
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

const (
	// CurrentSchemaVersion is the current payload schema version for Antibody records.
	CurrentSchemaVersion = 2

	SourceEpisodic = "episodic"
	SourceCurated  = "curated"
)

// Antibody represents a stored incident remedy ("cured") or anti-memory ("failed_attempt").
type Antibody struct {
	ID            string     `json:"id"`
	SchemaVersion int        `json:"schema_version,omitempty"`
	Source        string     `json:"source,omitempty"` // episodic | curated (empty = legacy episodic)
	KBPath        string     `json:"kb_path,omitempty"`
	Title         string     `json:"title,omitempty"`
	IncidentID    string     `json:"incident_id,omitempty"`
	Host          string     `json:"host,omitempty"`
	Hosts         []string   `json:"hosts,omitempty"`
	Unit          string     `json:"unit"`
	Units         []string   `json:"units,omitempty"`
	Tags          []string   `json:"tags,omitempty"`
	ErrorSig      string     `json:"error_sig"`
	RootCause     string     `json:"root_cause,omitempty"`
	FixSummary    string     `json:"fix_summary,omitempty"`
	Verdict       string     `json:"verdict,omitempty"`
	ChangedFiles  []string   `json:"changed_files,omitempty"`
	DiffSummary   string     `json:"diff_summary,omitempty"`
	Outcome       string     `json:"outcome"`          // cured | failed_attempt
	Status        string     `json:"status,omitempty"` // provisional | verified | relapsed | draft | deprecated | revoked
	Revoked       bool       `json:"revoked,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
	ContentHash   string     `json:"content_hash,omitempty"`
	VerifiedAt    *time.Time `json:"verified_at,omitempty"`
	SeenCount     int        `json:"seen_count,omitempty"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
	RecalledIDs   []string   `json:"recalled_ids,omitempty"`
	Model         string     `json:"model,omitempty"`
	Timestamp     time.Time  `json:"ts"`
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
	return newClient(cfg)
}

// NewQdrantOnly creates a Client for Qdrant payload/point operations that do not require an embeddings endpoint
// (e.g. Get, ScrollAll, Delete, Revoke). Returns nil if QdrantURL is empty.
func NewQdrantOnly(cfg Config) *Client {
	if strings.TrimSpace(cfg.QdrantURL) == "" {
		return nil
	}
	return newClient(cfg)
}

func newClient(cfg Config) *Client {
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

// Collection returns the configured Qdrant collection name.
func (c *Client) Collection() string {
	if c == nil {
		return ""
	}
	return c.cfg.Collection
}

// EnsureCollection idempotently creates the Qdrant collection with Cosine distance
// and ensures payload indexes exist for common filter fields.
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
	indexes := []struct {
		field  string
		schema string
	}{
		{"source", "keyword"},
		{"status", "keyword"},
		{"unit", "keyword"},
		{"units", "keyword"},
		{"outcome", "keyword"},
		{"revoked", "bool"},
	}
	for _, idx := range indexes {
		idxBody := map[string]any{
			"field_name":   idx.field,
			"field_schema": idx.schema,
		}
		istatus, ierr := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/collections/%s/index", c.cfg.QdrantURL, c.cfg.Collection), idxBody, nil)
		// Older/mock servers may not implement /index or may return 409 if already present; ignore 404/405/409.
		if ierr != nil && istatus != http.StatusConflict && istatus != http.StatusNotFound && istatus != http.StatusMethodNotAllowed {
			return ierr
		}
	}
	return nil
}

// Embed computes a dense embedding vector for text.
func (c *Client) Embed(ctx context.Context, text string) ([]float32, error) {
	if c == nil {
		return nil, fmt.Errorf("memory client disabled")
	}
	if strings.TrimSpace(c.cfg.EmbedURL) == "" {
		return nil, fmt.Errorf("embed_url not configured")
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

// Store embeds and upserts an Antibody into Qdrant using default embedding text.
func (c *Client) Store(ctx context.Context, ab Antibody) error {
	embedText := strings.TrimSpace(fmt.Sprintf("%s %s %s %s", ab.Unit, ab.ErrorSig, ab.RootCause, ab.FixSummary))
	return c.Upsert(ctx, ab, embedText)
}

// Upsert embeds embedText and upserts an Antibody into Qdrant.
func (c *Client) Upsert(ctx context.Context, ab Antibody, embedText string) error {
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

// Get retrieves a single Antibody by Qdrant point ID.
func (c *Client) Get(ctx context.Context, pointID string) (*Antibody, error) {
	if c == nil {
		return nil, fmt.Errorf("memory client disabled")
	}
	pointID = strings.TrimSpace(pointID)
	if pointID == "" {
		return nil, fmt.Errorf("empty point id")
	}
	var resp struct {
		Result struct {
			ID      any      `json:"id"`
			Payload Antibody `json:"payload"`
		} `json:"result"`
	}
	endpoint := fmt.Sprintf("%s/collections/%s/points/%s", c.cfg.QdrantURL, c.cfg.Collection, url.PathEscape(pointID))
	if _, err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return nil, err
	}
	ab := resp.Result.Payload
	if ab.ID == "" && resp.Result.ID != nil {
		ab.ID = fmt.Sprint(resp.Result.ID)
	}
	return &ab, nil
}

// ScrollAll paginates through all points matching optional Qdrant filter without requiring an embeddings endpoint.
func (c *Client) ScrollAll(ctx context.Context, filter map[string]any, pageSize int) ([]Antibody, error) {
	if c == nil {
		return nil, fmt.Errorf("memory client disabled")
	}
	if pageSize <= 0 {
		pageSize = 200
	}
	var all []Antibody
	var offset any
	for {
		reqBody := map[string]any{
			"limit":        pageSize,
			"with_payload": true,
			"with_vector":  false,
		}
		if filter != nil {
			reqBody["filter"] = filter
		}
		if offset != nil {
			reqBody["offset"] = offset
		}
		var resp struct {
			Result struct {
				Points []struct {
					ID      any      `json:"id"`
					Payload Antibody `json:"payload"`
				} `json:"points"`
				NextPageOffset any `json:"next_page_offset"`
			} `json:"result"`
		}
		status, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/scroll", c.cfg.QdrantURL, c.cfg.Collection), reqBody, &resp)
		if err != nil {
			if status == http.StatusNotFound {
				return nil, nil
			}
			return nil, err
		}
		for _, p := range resp.Result.Points {
			ab := p.Payload
			if ab.ID == "" && p.ID != nil {
				ab.ID = fmt.Sprint(p.ID)
			}
			all = append(all, ab)
		}
		if resp.Result.NextPageOffset == nil || len(resp.Result.Points) == 0 {
			break
		}
		offset = resp.Result.NextPageOffset
	}
	return all, nil
}

// List performs a read-only scroll of stored records from Qdrant without requiring an embedding endpoint.
func List(ctx context.Context, cfg Config, limit int) ([]Antibody, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.QdrantURL), "/")
	if base == "" {
		return nil, fmt.Errorf("qdrant_url is not configured")
	}
	if cfg.Collection == "" {
		cfg.Collection = "rhizod_antibodies"
	}
	if limit <= 0 {
		limit = 200
	}
	c := &Client{
		cfg:  Config{QdrantURL: base, QdrantKeyFile: cfg.QdrantKeyFile, Collection: cfg.Collection},
		http: &http.Client{Timeout: 10 * time.Second},
	}
	reqBody := map[string]any{
		"limit":        limit,
		"with_payload": true,
		"with_vector":  false,
	}
	var resp struct {
		Result struct {
			Points []struct {
				ID      any      `json:"id"`
				Payload Antibody `json:"payload"`
			} `json:"points"`
		} `json:"result"`
	}
	if _, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/scroll", c.cfg.QdrantURL, c.cfg.Collection), reqBody, &resp); err != nil {
		return nil, err
	}
	out := make([]Antibody, 0, len(resp.Result.Points))
	for _, p := range resp.Result.Points {
		ab := p.Payload
		if ab.ID == "" {
			ab.ID = fmt.Sprint(p.ID)
		}
		out = append(out, ab)
	}
	return out, nil
}

// Delete removes the given point IDs from Qdrant.
func (c *Client) Delete(ctx context.Context, ids []string) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}
	if c == nil || len(ids) == 0 {
		return nil
	}
	reqBody := map[string]any{
		"points": ids,
	}
	_, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/delete?wait=true", c.cfg.QdrantURL, c.cfg.Collection), reqBody, nil)
	return err
}

// Revoke quarantines an antibody point in Qdrant by setting revoked=true and status="revoked".
func (c *Client) Revoke(ctx context.Context, pointID, reason string) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}
	if c == nil {
		return nil
	}
	pointID = strings.TrimSpace(pointID)
	if pointID == "" {
		return fmt.Errorf("empty point id")
	}
	payload := map[string]any{
		"revoked":        true,
		"status":         "revoked",
		"revoked_reason": strings.TrimSpace(reason),
	}
	reqBody := map[string]any{
		"points":  []string{pointID},
		"payload": payload,
	}
	_, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/payload?wait=true", c.cfg.QdrantURL, c.cfg.Collection), reqBody, nil)
	return err
}

// UpdatePayload updates arbitrary payload fields on an existing point in Qdrant.
func (c *Client) UpdatePayload(ctx context.Context, pointID string, payload map[string]any) error {
	if c != nil && !c.cfg.Gate.Allow("memory", c.cfg.Collection) {
		return fmt.Errorf("authority denied memory write")
	}
	if c == nil || strings.TrimSpace(pointID) == "" || len(payload) == 0 {
		return nil
	}
	reqBody := map[string]any{
		"points":  []string{strings.TrimSpace(pointID)},
		"payload": payload,
	}
	_, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/payload?wait=true", c.cfg.QdrantURL, c.cfg.Collection), reqBody, nil)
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

// Recall embeds queryText and retrieves similar antibodies (remedies followed by anti-memory warnings).
func (c *Client) Recall(ctx context.Context, queryText string) ([]Hit, error) {
	rr, err := c.RecallForTarget(ctx, queryText, "", "")
	if err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(rr.Remedies)+len(rr.Warnings))
	hits = append(hits, rr.Remedies...)
	hits = append(hits, rr.Warnings...)
	return hits, nil
}

// RecallForHost embeds queryText, applies 3-way quarantine/disposition filtering and source/status ranking boosts,
// and returns partitioned Remedies (top TopK) and anti-memory Warnings (up to 2).
func (c *Client) RecallForHost(ctx context.Context, queryText, host string) (RecallResult, error) {
	return c.RecallForTarget(ctx, queryText, host, "")
}

// RecallForTarget embeds queryText, applies 3-way quarantine/disposition filtering, source/status boosts,
// optional unit-match boost, and mild recency decay on episodic records.
func (c *Client) RecallForTarget(ctx context.Context, queryText, host, unit string) (RecallResult, error) {
	if c == nil {
		return RecallResult{}, nil
	}
	// Recall must not create a missing collection.
	vec, err := c.Embed(ctx, queryText)
	if err != nil {
		return RecallResult{}, err
	}
	limit := c.cfg.TopK * 5
	if limit < 15 {
		limit = 15
	}
	rawThreshold := c.cfg.MinScore - maxBoost
	if rawThreshold < 0 {
		rawThreshold = 0
	}
	reqBody := map[string]any{
		"vector":          vec,
		"limit":           limit,
		"with_payload":    true,
		"score_threshold": rawThreshold,
	}
	var resp struct {
		Result []struct {
			ID      any      `json:"id"`
			Score   float64  `json:"score"`
			Payload Antibody `json:"payload"`
		} `json:"result"`
	}
	if _, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/collections/%s/points/search", c.cfg.QdrantURL, c.cfg.Collection), reqBody, &resp); err != nil {
		return RecallResult{}, err
	}
	now := time.Now().UTC()
	var remedies, warnings []Hit
	for _, r := range resp.Result {
		ab := r.Payload
		if ab.ID == "" && r.ID != nil {
			ab.ID = fmt.Sprint(r.ID)
		}
		disp, _ := Classify(ab, host)
		if disp == DispositionQuarantined {
			continue
		}
		boosted := applyBoostForTarget(r.Score, ab, unit, now)
		if boosted < c.cfg.MinScore {
			continue
		}
		hit := Hit{
			ID:       fmt.Sprint(r.ID),
			Score:    boosted,
			Antibody: ab,
		}
		switch disp {
		case DispositionRemedy:
			remedies = append(remedies, hit)
		case DispositionAntiMemory:
			warnings = append(warnings, hit)
		}
	}
	sortHits := func(s []Hit) {
		sort.SliceStable(s, func(i, j int) bool {
			return s[i].Score > s[j].Score
		})
	}
	sortHits(remedies)
	sortHits(warnings)
	if len(remedies) > c.cfg.TopK {
		remedies = remedies[:c.cfg.TopK]
	}
	if len(warnings) > maxAntiMemoryWarnings {
		warnings = warnings[:maxAntiMemoryWarnings]
	}
	return RecallResult{Remedies: remedies, Warnings: warnings}, nil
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
