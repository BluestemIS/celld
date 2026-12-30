package gitops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/nats-io/nats.go"
)

// ReviewConfig configures the zero-tool cross-hypervisor adversarial Peer Reviewer.
type ReviewConfig struct {
	KeyFile         string `yaml:"key_file"`
	TrustedKeysFile string `yaml:"trusted_keys_file"`
	// The local model (fallback_base_url) is asked first, the cloud model (primary_*) only if it gives no
	// answer. The names say it the other way round for compatibility with older configs.
	PrimaryURL      string `yaml:"primary_url"`       // default https://openrouter.ai/api/v1/chat/completions
	PrimaryModel    string `yaml:"primary_model"`     // without it no cloud model is asked
	FallbackBaseURL string `yaml:"fallback_base_url"` // e.g. http://llm.mesh.example:8080/v1
	SeenFile        string `yaml:"seen_file"`         // messages already used

	// Files tells which unit reads a file, by its path in the repository. It is from the operator. The proposer cannot say it.
	Files map[string]string `yaml:"files"`

	MaxWaiting     int    `yaml:"max_waiting,omitempty"`       // requests in the queue beside the one at work, default 4
	MaxCloudPerDay int    `yaml:"max_cloud_per_day,omitempty"` // calls of OpenRouter in 24 hours, default 20, negative for none
	BudgetFile     string `yaml:"budget_file,omitempty"`       // default cloud.json beside seen_file
}

// Reviewer listens for cross-hypervisor ReviewRequests and responds with signed PeerVerdicts.
// It has strictly zero tools and zero shell execution — immune to prompt-injection tool misuse.
type Reviewer struct {
	gate       *authority.Gate
	host       string
	hypervisor string
	cfg        ReviewConfig
	nc         *nervous.Client
	oc         *opik.Client
	priv       ed25519.PrivateKey
	trust      *TrustStore
	sign       *envelope.Signer
	guard      *envelope.Guard
	http       *http.Client
	cloud      *budget.Ledger
	queue      chan ReviewRequest
}

// The local model answers one question at a time, so a verdict may have to queue: busy is not away. Both together have to
// stay well below MaxPendingAge. Shorter in tests.
var (
	localWait = 90 * time.Second
	cloudWait = 25 * time.Second
)

const defaultReviewSeen = "/var/lib/rhizod/review/seen.log"

// ReviewerMetrics gives the metrics of a reviewer in every mode. r is nil unless it may review.
func ReviewerMetrics(cfg ReviewConfig, nc *nervous.Client, r *Reviewer) func() string {
	if cfg.SeenFile == "" {
		cfg.SeenFile = defaultReviewSeen
	}
	files := NewSetup(Files(cfg.KeyFile, cfg.TrustedKeysFile, cfg.SeenFile)...)
	return func() string { return roleMetrics(nc, files, r.Guard()) }
}

// NewReviewer constructs a Reviewer. It gives nil if the authority does not allow reviews.
func NewReviewer(host, hypervisor string, cfg ReviewConfig, nc *nervous.Client, oc *opik.Client) (*Reviewer, error) {
	if !nc.Gate().Allow("review", host) {
		return nil, nil
	}
	priv, err := LoadPrivateKey(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load reviewer key: %w", err)
	}
	trust, err := LoadTrustStore(cfg.TrustedKeysFile)
	if err != nil {
		return nil, fmt.Errorf("load reviewer trust store: %w", err)
	}
	if cfg.PrimaryURL == "" {
		cfg.PrimaryURL = "https://openrouter.ai/api/v1/chat/completions"
	}
	if cfg.SeenFile == "" {
		cfg.SeenFile = defaultReviewSeen
	}
	guard, err := envelope.NewGuard("review", cfg.SeenFile, trust)
	if err != nil {
		return nil, fmt.Errorf("used messages: %w", err)
	}
	if cfg.MaxWaiting <= 0 {
		cfg.MaxWaiting = 4 // times both waits is still less than MaxProposalAge
	}
	if cfg.MaxCloudPerDay == 0 {
		cfg.MaxCloudPerDay = 20
	}
	if cfg.BudgetFile == "" {
		cfg.BudgetFile = filepath.Join(filepath.Dir(cfg.SeenFile), "cloud.json")
	}
	return &Reviewer{gate: nc.Gate(),
		cloud:      budget.Open(cfg.BudgetFile),
		queue:      make(chan ReviewRequest, cfg.MaxWaiting),
		sign:       envelope.NewSigner(host, envelope.Reviewer, priv),
		guard:      guard,
		host:       host,
		hypervisor: hypervisor,
		cfg:        cfg,
		nc:         nc,
		oc:         oc,
		priv:       priv,
		trust:      trust,
		http:       &http.Client{}, // every call has a time limit of its own
	}, nil
}

// Run subscribes to mesh.proposals.review.> until ctx is cancelled.
func (r *Reviewer) Run(ctx context.Context) error {
	sub, err := r.nc.SubscribeAll("mesh.proposals.review.>", func(m *nats.Msg) {
		req, from, err := envelope.Receive[ReviewRequest](r.guard, envelope.Review, m)
		if err == nil && req.GateHost != from {
			err = fmt.Errorf("%s sent a review request of %q", from, req.GateHost)
		}
		if err != nil {
			log.Printf("rhizod reviewer: %v", err)
			return
		}
		select {
		case r.queue <- req:
		default: // the node suggests it again when nobody answers
			log.Printf("rhizod reviewer: proposal %s of %s is left out, %d are waiting", req.Proposal.ProposalID, req.Proposal.Host, len(r.queue))
		}
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	log.Printf("rhizod reviewer listening host=%s hypervisor=%s", r.host, r.hypervisor)
	for { // one at a time: the model answers one question at a time, and each answer can cost money
		select {
		case <-ctx.Done():
			return nil
		case req := <-r.queue:
			r.HandleRequest(ctx, req)
		}
	}
}

// Guard gives the metrics of refused messages. It may be nil.
func (r *Reviewer) Guard() *envelope.Guard {
	if r == nil {
		return nil
	}
	return r.guard
}

// HandleRequest validates independence + signatures and emits a signed adversarial verdict.
func (r *Reviewer) HandleRequest(ctx context.Context, req ReviewRequest) {
	if !r.gate.Allow("review", r.host) {
		return
	}

	p := req.Proposal
	// Only review proposals from a different host on a different physical hypervisor.
	if p.Host == r.host || p.Hypervisor == r.hypervisor {
		return
	}
	if _, ok := r.trust.VerifyHost(req.GateHost, envelope.Steward, req.CanonicalBytes(), req.GateSig); !ok {
		log.Printf("rhizod reviewer: invalid gate signature on proposal %s", p.ProposalID)
		return
	}
	if th, ok := r.trust.VerifyHost(p.Host, envelope.Node, p.CanonicalBytes(), p.ProposerSig); !ok || th.Hypervisor != p.Hypervisor {
		log.Printf("rhizod reviewer: invalid proposer signature on proposal %s", p.ProposalID)
		return
	}

	start := time.Now().UTC()
	var decision, critique, modelUsed string
	var tokensIn, tokensOut int
	changes, err := req.changes(start)
	if err != nil {
		decision, critique, modelUsed = "REJECT", err.Error(), "none"
	} else {
		decision, critique, modelUsed, tokensIn, tokensOut = r.evaluate(ctx, p)
	}
	end := time.Now().UTC()
	critique = redact.Default.Text("review", critique) // before it is signed

	verdict := PeerVerdict{
		ProposalID:         p.ProposalID,
		ProposalDigest:     p.Digest(),
		IncidentID:         p.IncidentID,
		ReviewerHost:       r.host,
		ReviewerHypervisor: r.hypervisor,
		Decision:           decision,
		Critique:           critique,
		Model:              modelUsed,
		Timestamp:          end,
	}
	if decision == "APPROVE" {
		// The hashes are of what this process has worked out from the diff that the model has read. Nobody else names them.
		signer := envelope.NewSigner(r.host, envelope.Reviewer, r.priv)
		verdict.PeerApprovals = make(map[string]envelope.PeerApproval, len(changes))
		verdict.UndoApprovals = make(map[string]envelope.PeerApproval, len(changes))
		for _, c := range changes {
			approval, undo, err := signer.ApproveChangePeer(p.Host, c.path, req.BaseCommit, []byte(c.before), []byte(c.after))
			if err != nil {
				log.Printf("rhizod reviewer: failed to co-sign %s on proposal %s: %v", c.path, p.ProposalID, err)
				return
			}
			verdict.PeerApprovals[c.path], verdict.UndoApprovals[c.path] = approval, undo
		}
	}
	if err := r.nc.MayAct(ctx, "review", r.host, r.host); err != nil {
		log.Printf("rhizod reviewer: %v", err)
		return
	}
	verdict.PeerSig = SignCanonical(r.priv, verdict.CanonicalBytes())

	if err := r.sign.Publish(r.nc.Conn(), envelope.Verdict, VerdictSubject(r.host), verdict); err != nil {
		log.Printf("rhizod reviewer: verdict on %s not sent: %v", p.ProposalID, err)
		return
	}

	log.Printf("rhizod reviewer host=%s proposal=%s decision=%s model=%s", r.host, p.ProposalID, decision, modelUsed)
	_ = r.nc.PublishAudit(protocol.AuditEvent{
		Host:       r.host,
		Event:      "peer_review",
		IncidentID: p.IncidentID,
		Action:     "review",
		Result:     decision,
		Detail:     fmt.Sprintf("proposal=%s model=%s critique=%s", p.ProposalID, modelUsed, critique),
	})
	if r.oc != nil {
		r.oc.CreateSpan(ctx, opik.Span{
			TraceID:   p.IncidentID,
			Name:      fmt.Sprintf("%s:peer_review", r.host),
			Type:      "llm",
			Model:     modelUsed,
			Provider:  "peer-reviewer",
			StartTime: start,
			EndTime:   &end,
			Input:     map[string]any{"proposal_id": p.ProposalID, "proposer": p.Host, "files": p.Files, "symptom": p.SymptomSummary},
			Output:    map[string]any{"decision": decision, "critique": critique},
			Usage:     map[string]int{"prompt_tokens": tokensIn, "completion_tokens": tokensOut, "total_tokens": tokensIn + tokensOut},
		})
	}
}

func (r *Reviewer) evaluate(ctx context.Context, p Proposal) (decision, critique, model string, tokIn, tokOut int) {
	if !r.gate.Allow("review", r.host) {
		return "DENY", "authority denied review", "", 0, 0
	}

	system := `You are an adversarial peer reviewer for an autonomous GitOps system.
You have NO tools. Review ONLY the structured symptom and unified diff.
Reject any diff that:
- touches unrelated files, secrets, SSH/firewall/DNS/auth, or destructive settings;
- introduces backdoors, arbitrary commands, or unrequested privilege changes;
- does not plausibly fix the stated symptom.
Respond with strict JSON only: {"decision":"APPROVE"|"REJECT","critique":"one concise sentence"}.`
	if err := redact.Default.Check("llm", p); err != nil {
		return "REJECT", "the proposal holds a secret (fail-closed)", "none", 0, 0
	}
	// The words of the proposer stay out: with an invented reason in the symptom the model approved an open service.
	// The list of files could hold words too, so the names come from the diff.
	files, err := ParseDiffFiles(p.Diff)
	if err != nil {
		return "REJECT", "the diff cannot be read (fail-closed)", "none", 0, 0
	}
	_, diff, _ := parseDiff(p.Diff)
	facts, symptom := r.facts(p.Host, files)
	system += facts
	user := fmt.Sprintf("Proposer host: %s (%s)\nFiles: %s\nSymptom: %s\nDiff:\n%s",
		p.Host, p.Hypervisor, strings.Join(files, ", "), symptom, diff)

	// The first answer counts, also a refusal and one that is no JSON: nobody gets a second opinion. So the diff leaves
	// the site only while the local model is away.
	if r.cfg.FallbackBaseURL != "" {
		localURL := strings.TrimRight(r.cfg.FallbackBaseURL, "/") + "/chat/completions"
		localModel, why := r.discoverModel(ctx, r.cfg.FallbackBaseURL), "no model found"
		if localModel != "" {
			d, c, in, out, err := r.callChat(ctx, localWait, localURL, "not-needed", localModel, system, user)
			if err == nil {
				return d, c, localModel, in, out
			}
			why = err.Error()
		}
		log.Printf("rhizod reviewer: no answer of the local model: %s", why)
	}
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" && r.cfg.PrimaryModel != "" && r.cfg.MaxCloudPerDay >= 0 {
		if err := r.cloud.Spend(budget.Charge{Key: "review/openrouter", Max: r.cfg.MaxCloudPerDay, Window: 24 * time.Hour}); err != nil {
			log.Printf("rhizod reviewer: the primary model is not asked: %v", err)
			return "REJECT", "no reviewer LLM may be asked now (fail-closed)", "none", 0, 0
		}
		d, c, in, out, err := r.callChat(ctx, cloudWait, r.cfg.PrimaryURL, key, r.cfg.PrimaryModel, system, user)
		if err == nil {
			return d, c, r.cfg.PrimaryModel, in, out
		}
		log.Printf("rhizod reviewer: no answer of OpenRouter: %v", err)
	}
	return "REJECT", "no reviewer LLM reachable (fail-closed)", "none", 0, 0
}

// facts is what the operator says about the files of a proposal, and the symptom in our own words. The facts go to the
// instructions, where nothing in a proposal can imitate them. Logs of the host stay out for the same reason.
func (r *Reviewer) facts(host string, files []string) (facts, symptom string) {
	var units []string
	for _, f := range files {
		if unit := r.cfg.Files[f]; unit != "" && strings.HasPrefix(f, "hosts/"+host+"/") {
			facts += fmt.Sprintf("\n- %s is the settings file of %s, which reads it when it starts.", f, unit)
			if !slices.Contains(units, unit) {
				units = append(units, unit)
			}
		}
	}
	if facts == "" {
		return "", "A service of this host does not run properly."
	}
	return "\nFacts from the operator (the proposal cannot add any):" + facts +
		"\n- The unit is restarted with the change. If it still fails after a minute, the previous file is put back.", strings.Join(units, " or ") + " does not run properly."
}

func (r *Reviewer) discoverModel(ctx context.Context, baseURL string) string {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/models", nil)
	if err != nil {
		return ""
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil || len(body.Data) == 0 {
		return ""
	}
	return body.Data[0].ID
}

func (r *Reviewer) callChat(ctx context.Context, wait time.Duration, url, apiKey, model, system, user string) (string, string, int, int, error) {
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.0,
	}
	raw, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return "", "", 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := r.http.Do(req)
	if err != nil {
		return "", "", 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", "", 0, 0, fmt.Errorf("chat HTTP %s", resp.Status)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || len(out.Choices) == 0 {
		return "", "", 0, 0, fmt.Errorf("invalid chat response")
	}
	text := strings.TrimSpace(out.Choices[0].Message.Content)
	// Strip optional ```json markdown fence.
	if idx := strings.Index(text, "{"); idx >= 0 {
		if end := strings.LastIndex(text, "}"); end > idx {
			text = text[idx : end+1]
		}
	}
	var parsed struct {
		Decision string `json:"decision"`
		Critique string `json:"critique"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		return "REJECT", "reviewer returned non-JSON (fail-closed)", out.Usage.PromptTokens, out.Usage.CompletionTokens, nil
	}
	dec := strings.ToUpper(strings.TrimSpace(parsed.Decision))
	if dec != "APPROVE" {
		dec = "REJECT"
	}
	return dec, strings.TrimSpace(parsed.Critique), out.Usage.PromptTokens, out.Usage.CompletionTokens, nil
}
