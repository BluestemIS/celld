// Package redact scrubs credentials from outbound payloads (prompts, traces, memories and mesh records)
// and blocks egress when configured canary markers or binary NUL payloads are present.
//
// Three ways, by what a payload can take:
//   - Marshal masks. For messages that must arrive, such as a record of an action.
//   - Scrub masks, but refuses a marker. For prompts.
//   - Check refuses. For content that would be wrong with a mask in it, such as a signed diff.
package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const secretNames = `password|passwd|passphrase|secret|token|vault_pass|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key`

var (
	// A text can be cut off before the end of a key.
	pemBlockRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	vaultRe    = regexp.MustCompile(`\$ANSIBLE_VAULT;[0-9.]+;[A-Z0-9_]+(?:\r?\n[+ \t-]*[0-9a-fA-F]+[ \t]*)*`)
	ageKeyRe   = regexp.MustCompile(`AGE-SECRET-KEY-1[A-Z0-9]{40,}`)
	authHdrRe  = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+`)
	bearerRe   = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`)
	jwtRe      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?`)
	apiTokenRe = regexp.MustCompile(`\b(?:sk-or-v1-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|or-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|tk_[a-z0-9]{20,}|[0-9]{8,10}:AA[A-Za-z0-9_-]{30,})`)
	urlCredRe  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)[^@\s/]+(@)`)
	flagRe     = regexp.MustCompile(`(?i)(--?[a-z0-9_-]*(?:` + secretNames + `)[ \t]+)[^\s\[-]\S{3,}`)
	// name, separator, value. The name can have a prefix (DB_PASSWORD) and quotes (JSON, also inside a string).
	kvSecretRe = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:` + secretNames + `))(\\*["']?[ \t]*[:=][ \t]*\\*)("(?:\\.|[^"\\\n])*"?|'[^'\n]*'?|[^"'\s,;}{\[]+)`)
	secretKey  = regexp.MustCompile(`(?i)(?:^|[_.-])(?:` + secretNames + `)$`)

	knownDestinations = map[string]bool{
		"llm":      true,
		"review":   true,
		"opik":     true,
		"memory":   true,
		"mesh":     true,
		"notify":   true,
		"executor": true,
	}
)

type blockKey struct{ dest, reason string }

type counters struct {
	mu      sync.Mutex
	scrubs  map[string]uint64
	blocked map[blockKey]uint64
}

// Scrubber applies deterministic secret redaction and canary blocking. A nil Scrubber still scrubs built-in patterns.
type Scrubber struct {
	markers atomic.Pointer[[]string]
	base    *Scrubber // its markers count too
	n       *counters
}

// Default is the filter of this process. Everything that leaves it by the mesh, Opik or the memory passes here.
var Default = New()

// New creates a Scrubber with optional exact canary markers that abort egress when encountered.
func New(markers ...string) *Scrubber {
	s := &Scrubber{n: &counters{scrubs: make(map[string]uint64), blocked: make(map[blockKey]uint64)}}
	s.SetMarkers(markers...)
	return s
}

// SetMarkers replaces the markers of s.
func (s *Scrubber) SetMarkers(markers ...string) {
	var clean []string
	for _, m := range markers {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	s.markers.Store(&clean)
}

// With gives a Scrubber that also knows markers, and counts together with s.
func (s *Scrubber) With(markers ...string) *Scrubber {
	c := &Scrubber{base: s, n: s.n}
	c.SetMarkers(markers...)
	return c
}

func (s *Scrubber) allMarkers() []string {
	var out []string
	for ; s != nil; s = s.base {
		out = append(out, *s.markers.Load()...)
	}
	return out
}

func normDest(dest string) string {
	if knownDestinations[dest] {
		return dest
	}
	return "other"
}

// Scrub redacts secrets from text for destination dest. If text contains a configured canary marker,
// NUL bytes or invalid UTF-8, Scrub returns an empty string and a non-nil error so the caller aborts egress.
func (s *Scrubber) Scrub(dest, text string) (string, error) {
	d := normDest(dest)
	if strings.IndexByte(text, 0) >= 0 || !utf8.ValidString(text) {
		s.incBlock(d, "binary")
		return "", fmt.Errorf("redact: %s payload rejected (binary or invalid UTF-8)", d)
	}
	if s.marked(text) {
		s.incBlock(d, "canary")
		return "", fmt.Errorf("redact: %s payload blocked by canary marker", d)
	}
	out := scrubPatterns(text)
	if out != text {
		s.incScrub(d)
	}
	return out, nil
}

// Text scrubs secrets unconditionally (replacing NUL/invalid UTF-8 and any configured markers too),
// suitable for local bounded diagnostic strings that must never fail closed.
func (s *Scrubber) Text(dest, text string) string {
	out := s.mask(text)
	if out != text {
		s.incScrub(normDest(dest))
	}
	return out
}

// Marshal is json.Marshal with every secret in every string masked, however deep. It never refuses a payload
// for its content. Without a secret the result is exactly that of json.Marshal.
func (s *Scrubber) Marshal(dest string, v any) ([]byte, error) {
	data, clean, err := s.clean(v)
	if err != nil || clean == nil {
		return data, err
	}
	s.incScrub(normDest(dest))
	return json.Marshal(clean)
}

// Request is Marshal for a request to a model: it refuses a marker instead of masking it.
func (s *Scrubber) Request(dest string, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if s.marked(string(raw)) {
		s.incBlock(normDest(dest), "canary")
		return nil, fmt.Errorf("redact: %s request blocked by canary marker", normDest(dest))
	}
	return s.Marshal(dest, json.RawMessage(raw))
}

// Check refuses v if Marshal would change it. The error does not repeat the secret.
func (s *Scrubber) Check(dest string, v any) error {
	data, clean, err := s.clean(v)
	if err != nil || clean == nil {
		return err
	}
	d, reason := normDest(dest), "secret"
	if s.marked(string(data)) {
		reason = "canary"
	}
	s.incBlock(d, reason)
	return fmt.Errorf("redact: %s payload refused, it holds a secret or a marker", d)
}

// clean gives the JSON of v and, only if a secret is in it, the masked document.
func (s *Scrubber) clean(v any) (data []byte, clean any, err error) {
	if data, err = json.Marshal(v); err != nil {
		return nil, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err = dec.Decode(&doc); err != nil {
		return nil, nil, err
	}
	if doc, changed := s.walk(doc); changed {
		return data, doc, nil
	}
	return data, nil, nil
}

func (s *Scrubber) walk(v any) (any, bool) {
	changed := false
	switch x := v.(type) {
	case string:
		out := s.mask(x)
		return out, out != x
	case []any:
		for i := range x {
			var c bool
			x[i], c = s.walk(x[i])
			changed = changed || c
		}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			var c bool
			if text, ok := val.(string); ok && secretKey.MatchString(k) && isSecretValue(text) {
				val, c = "[REDACTED:SECRET]", true
			} else {
				val, c = s.walk(val)
			}
			name := s.mask(k)
			changed = changed || c || name != k
			out[name] = val
		}
		return out, changed
	}
	return v, changed
}

func (s *Scrubber) mask(text string) string {
	out := strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "\ufffd")
	for _, m := range s.allMarkers() {
		out = strings.ReplaceAll(out, m, "[REDACTED:CANARY]")
	}
	return scrubPatterns(out)
}

func (s *Scrubber) marked(text string) bool {
	return slices.ContainsFunc(s.allMarkers(), func(m string) bool { return strings.Contains(text, m) })
}

func (s *Scrubber) incScrub(dest string) {
	if s == nil {
		return
	}
	s.n.mu.Lock()
	s.n.scrubs[dest]++
	s.n.mu.Unlock()
}

func (s *Scrubber) incBlock(dest, reason string) {
	if s == nil {
		return
	}
	s.n.mu.Lock()
	s.n.blocked[blockKey{dest: dest, reason: reason}]++
	s.n.mu.Unlock()
}

func scrubPatterns(in string) string {
	out := pemBlockRe.ReplaceAllString(in, "[REDACTED:PRIVATE_KEY]")
	out = vaultRe.ReplaceAllString(out, "[REDACTED:ANSIBLE_VAULT]")
	out = ageKeyRe.ReplaceAllString(out, "[REDACTED:AGE_KEY]")
	out = authHdrRe.ReplaceAllString(out, "${1}[REDACTED:TOKEN]")
	out = bearerRe.ReplaceAllString(out, "${1}[REDACTED:TOKEN]")
	out = jwtRe.ReplaceAllString(out, "[REDACTED:TOKEN]")
	out = apiTokenRe.ReplaceAllString(out, "[REDACTED:API_KEY]")
	out = urlCredRe.ReplaceAllString(out, "${1}[REDACTED:URL_SECRET]${2}")
	out = flagRe.ReplaceAllString(out, "${1}[REDACTED:SECRET]")
	return kvSecretRe.ReplaceAllStringFunc(out, func(m string) string {
		p := kvSecretRe.FindStringSubmatch(m)
		value, open, end := p[3], "", ""
		if q := value[:1]; q == `"` || q == "'" {
			open, value = q, value[1:]
			if strings.HasSuffix(value, q) {
				end, value = q, value[:len(value)-1]
			}
		}
		if !isSecretValue(value) {
			return m
		}
		return p[1] + p[2] + open + "[REDACTED:SECRET]" + end
	})
}

// isSecretValue leaves out what stands after a secret name but is none: empty words, references and masks.
func isSecretValue(v string) bool {
	switch strings.ToLower(v) {
	case "none", "null", "true", "false":
		return false
	}
	return len(v) >= 4 && !strings.HasPrefix(v, "[REDACTED:") && !strings.HasPrefix(v, "{{") && !strings.HasPrefix(v, "${")
}

// Metrics renders Prometheus exposition counters for redactions and blocked egress.
func (s *Scrubber) Metrics(role string) string {
	if s == nil {
		return ""
	}
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	var scrubs, blocks []string
	for dest, n := range s.n.scrubs {
		scrubs = append(scrubs, fmt.Sprintf("celld_redactions_total{role=%q,destination=%q} %d\n", role, dest, n))
	}
	for k, n := range s.n.blocked {
		blocks = append(blocks, fmt.Sprintf("celld_redaction_blocks_total{role=%q,destination=%q,reason=%q} %d\n", role, k.dest, k.reason, n))
	}
	sort.Strings(scrubs)
	sort.Strings(blocks)
	out := ""
	if len(scrubs) > 0 {
		out = "# HELP celld_redactions_total Payloads in which a secret was masked.\n# TYPE celld_redactions_total counter\n" + strings.Join(scrubs, "")
	}
	if len(blocks) > 0 {
		out += "# HELP celld_redaction_blocks_total Payloads that were not sent because of their content.\n# TYPE celld_redaction_blocks_total counter\n" + strings.Join(blocks, "")
	}
	return out
}
