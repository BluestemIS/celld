package kb

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/redact"
	"gopkg.in/yaml.v3"
)

const (
	// MaxEmbedBytes caps the problem-focused embedding text sent to local GGUF/OpenAI embedders.
	MaxEmbedBytes = 1800

	StatusDraft      = "draft"
	StatusVerified   = "verified"
	StatusDeprecated = "deprecated"
	StatusRevoked    = "revoked"
)

var (
	// Fixed RFC 4122 namespace UUID derived once for rhizod curated KB paths.
	kbNamespaceUUID = [16]byte{0x6b, 0x62, 0x72, 0x68, 0x69, 0x7a, 0x6f, 0x64, 0x80, 0x01, 0x42, 0x53, 0x49, 0x53, 0x00, 0x01}

	validStatuses = map[string]bool{
		StatusDraft:      true,
		StatusVerified:   true,
		StatusDeprecated: true,
		StatusRevoked:    true,
	}
	validVerdicts = map[string]bool{
		"":            true,
		"RESTART":     true,
		"CHANGE":      true,
		"NEEDS HUMAN": true,
		"MANUAL":      true,
		"NO ACTION":   true,
	}
	slugNonAlnumRe = regexp.MustCompile(`[^a-z0-9._-]+`)
	multiDashRe    = regexp.MustCompile(`-+`)
)

// Frontmatter represents the YAML metadata header of a curated KB Markdown file.
type Frontmatter struct {
	ID             string    `yaml:"id"`
	SchemaVersion  int       `yaml:"schema_version"`
	Title          string    `yaml:"title"`
	Status         string    `yaml:"status"`
	Units          []string  `yaml:"units"`
	Hosts          []string  `yaml:"hosts,omitempty"`
	Verdict        string    `yaml:"verdict,omitempty"`
	ManagedFiles   []string  `yaml:"managed_files,omitempty"`
	Symptoms       []string  `yaml:"symptoms,omitempty"`
	Tags           []string  `yaml:"tags,omitempty"`
	SourceIncident string    `yaml:"source_incident,omitempty"`
	SourceAntibody string    `yaml:"source_antibody,omitempty"`
	CreatedAt      time.Time `yaml:"created_at,omitempty"`
	UpdatedAt      time.Time `yaml:"updated_at,omitempty"`
}

// Entry represents a parsed curated KB Markdown file.
type Entry struct {
	Frontmatter
	KBPath       string // normalized repo/kb-relative slash path
	ContentHash  string // SHA-256 hex digest of raw canonical file bytes
	Problem      string
	RootCause    string
	Fix          string
	Verification string
	Body         string
}

// ValidationIssue describes one problem found while validating a KB directory.
type ValidationIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (v ValidationIssue) Error() string {
	return fmt.Sprintf("%s: %s", v.Path, v.Message)
}

// PointID returns a deterministic RFC 4122 UUIDv5 derived from normalized kb_path.
func PointID(kbPath string) string {
	norm := filepath.ToSlash(filepath.Clean(kbPath))
	h := sha1.New()
	h.Write(kbNamespaceUUID[:])
	h.Write([]byte(norm))
	sum := h.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x50 // version 5
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// Parse parses a YAML-frontmatter Markdown KB entry and computes its ContentHash.
func Parse(relPath string, raw []byte) (Entry, error) {
	relPath = filepath.ToSlash(filepath.Clean(relPath))
	fmBytes, body, err := splitFrontmatter(raw)
	if err != nil {
		return Entry{}, err
	}
	var fm Frontmatter
	dec := yaml.NewDecoder(bytes.NewReader(fmBytes))
	dec.KnownFields(true)
	if err := dec.Decode(&fm); err != nil {
		return Entry{}, fmt.Errorf("frontmatter: %w", err)
	}
	fm.ID = strings.TrimSpace(fm.ID)
	fm.Title = strings.TrimSpace(fm.Title)
	fm.Status = strings.ToLower(strings.TrimSpace(fm.Status))
	fm.Verdict = strings.ToUpper(strings.TrimSpace(fm.Verdict))
	if fm.SchemaVersion == 0 {
		fm.SchemaVersion = memory.CurrentSchemaVersion
	}
	if err := validateFrontmatter(fm); err != nil {
		return Entry{}, err
	}
	sections := parseSections(body)
	sum := sha256.Sum256(raw)
	return Entry{
		Frontmatter:  fm,
		KBPath:       relPath,
		ContentHash:  hex.EncodeToString(sum[:]),
		Problem:      sections["problem"],
		RootCause:    sections["root_cause"],
		Fix:          sections["fix"],
		Verification: sections["verification"],
		Body:         strings.TrimSpace(body),
	}, nil
}

func validateFrontmatter(fm Frontmatter) error {
	if fm.ID == "" {
		return errors.New("missing required field: id")
	}
	if fm.Title == "" {
		return errors.New("missing required field: title")
	}
	if !validStatuses[fm.Status] {
		return fmt.Errorf("invalid status %q (want draft|verified|deprecated|revoked)", fm.Status)
	}
	if len(fm.Units) == 0 {
		return errors.New("missing required field: units")
	}
	for _, u := range fm.Units {
		if strings.TrimSpace(u) == "" {
			return errors.New("units must not contain empty values")
		}
	}
	if fm.SchemaVersion < 1 || fm.SchemaVersion > memory.CurrentSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (want 1..%d)", fm.SchemaVersion, memory.CurrentSchemaVersion)
	}
	if !validVerdicts[fm.Verdict] {
		return fmt.Errorf("invalid verdict %q (want RESTART|CHANGE|NEEDS HUMAN|MANUAL|NO ACTION)", fm.Verdict)
	}
	return nil
}

// Render deterministically serializes an Entry as YAML frontmatter + Markdown sections.
func Render(e Entry) ([]byte, error) {
	if e.SchemaVersion == 0 {
		e.SchemaVersion = memory.CurrentSchemaVersion
	}
	fmBytes, err := yaml.Marshal(e.Frontmatter)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("---\n")
	b.Write(fmBytes)
	b.WriteString("---\n\n")
	if strings.TrimSpace(e.Body) != "" {
		b.WriteString(strings.TrimSpace(e.Body))
		b.WriteString("\n")
		return []byte(b.String()), nil
	}
	writeSection := func(heading, content string) {
		b.WriteString("## " + heading + "\n")
		if strings.TrimSpace(content) != "" {
			b.WriteString(strings.TrimSpace(content))
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	writeSection("Problem & Symptoms", e.Problem)
	writeSection("Root Cause", e.RootCause)
	writeSection("Fix", e.Fix)
	writeSection("Verification", e.Verification)
	return []byte(strings.TrimRight(b.String(), "\n") + "\n"), nil
}

// LoadDir walks dir for *.md entries (skipping README.md), validates syntax, uniqueness, and secret/canary checks.
func LoadDir(dir string, scrubber *redact.Scrubber) ([]Entry, []ValidationIssue, error) {
	if scrubber == nil {
		scrubber = redact.Default
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", dir)
	}
	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".md") || strings.EqualFold(name, "README.md") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(files)

	var entries []Entry
	var issues []ValidationIssue
	seenIDs := make(map[string]string)

	for _, path := range files {
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			issues = append(issues, ValidationIssue{Path: rel, Message: err.Error()})
			continue
		}
		// Fail closed on BOTH raw secrets and canary markers.
		if err := scrubber.Check("memory", string(raw)); err != nil {
			issues = append(issues, ValidationIssue{Path: rel, Message: "secret/canary check failed: " + err.Error()})
			continue
		}
		e, err := Parse(rel, raw)
		if err != nil {
			issues = append(issues, ValidationIssue{Path: rel, Message: err.Error()})
			continue
		}
		if prev, dup := seenIDs[e.ID]; dup {
			issues = append(issues, ValidationIssue{Path: rel, Message: fmt.Sprintf("duplicate id %q (already in %s)", e.ID, prev)})
			continue
		}
		seenIDs[e.ID] = rel
		entries = append(entries, e)
	}
	return entries, issues, nil
}

// Validate checks every Markdown entry in dir using LoadDir.
func Validate(dir string, scrubber *redact.Scrubber) ([]ValidationIssue, error) {
	_, issues, err := LoadDir(dir, scrubber)
	return issues, err
}

// ToAntibody maps a curated KB Entry to a Qdrant Antibody payload and a problem-focused,
// length-capped embedding text.
func ToAntibody(e Entry) (memory.Antibody, string) {
	ts := e.UpdatedAt
	if ts.IsZero() {
		ts = e.CreatedAt
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	fixSummary := strings.TrimSpace(e.Fix)
	if v := strings.TrimSpace(e.Verification); v != "" {
		if fixSummary != "" {
			fixSummary += "\nVerification: " + v
		} else {
			fixSummary = "Verification: " + v
		}
	}
	ab := memory.Antibody{
		ID:            PointID(e.KBPath),
		SchemaVersion: memory.CurrentSchemaVersion,
		Source:        memory.SourceCurated,
		KBPath:        e.KBPath,
		Title:         e.Title,
		IncidentID:    e.SourceIncident,
		Hosts:         append([]string(nil), e.Hosts...),
		Unit:          e.Units[0],
		Units:         append([]string(nil), e.Units...),
		Tags:          append([]string(nil), e.Tags...),
		ErrorSig:      strings.Join(e.Symptoms, " | "),
		RootCause:     strings.TrimSpace(e.RootCause),
		FixSummary:    fixSummary,
		Verdict:       e.Verdict,
		ChangedFiles:  append([]string(nil), e.ManagedFiles...),
		Outcome:       "cured",
		Status:        e.Status,
		Revoked:       e.Status == StatusRevoked,
		ContentHash:   e.ContentHash,
		Timestamp:     ts.UTC(),
	}
	// Problem-focused embedding text avoids diluting symptom similarity with long Fix prose.
	var eb strings.Builder
	eb.WriteString(strings.Join(e.Units, " "))
	eb.WriteString(" ")
	eb.WriteString(e.Title)
	if len(e.Symptoms) > 0 {
		eb.WriteString(" ")
		eb.WriteString(strings.Join(e.Symptoms, " "))
	}
	if strings.TrimSpace(e.Problem) != "" {
		eb.WriteString(" ")
		eb.WriteString(strings.TrimSpace(e.Problem))
	}
	if strings.TrimSpace(e.RootCause) != "" {
		eb.WriteString(" ")
		eb.WriteString(strings.TrimSpace(e.RootCause))
	}
	embedText := probe.Clip(strings.TrimSpace(eb.String()), MaxEmbedBytes)
	return ab, embedText
}

func splitFrontmatter(raw []byte) (fm []byte, body string, err error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return nil, "", errors.New("missing opening YAML frontmatter delimiter ---")
	}
	rest := text[4:]
	idx := strings.Index(rest, "\n---\n")
	if idx < 0 {
		if strings.HasSuffix(rest, "\n---") {
			return []byte(strings.TrimSuffix(rest, "\n---")), "", nil
		}
		return nil, "", errors.New("missing closing YAML frontmatter delimiter ---")
	}
	return []byte(rest[:idx]), rest[idx+5:], nil
}

func parseSections(body string) map[string]string {
	out := make(map[string]string)
	var cur string
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimSpace(buf.String())
		}
		buf.Reset()
	}
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			flush()
			heading := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "## ")))
			switch {
			case strings.HasPrefix(heading, "problem"), strings.HasPrefix(heading, "symptom"):
				cur = "problem"
			case strings.HasPrefix(heading, "root cause"):
				cur = "root_cause"
			case strings.HasPrefix(heading, "fix"), strings.HasPrefix(heading, "remediation"):
				cur = "fix"
			case strings.HasPrefix(heading, "verif"):
				cur = "verification"
			default:
				cur = ""
			}
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

func sanitizeSegment(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugNonAlnumRe.ReplaceAllString(s, "-")
	s = multiDashRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if s == "" {
		return "entry"
	}
	if len(s) > 64 {
		s = strings.Trim(s[:64], "-.")
	}
	if s == "" {
		return "entry"
	}
	return s
}

func safeTargetPath(baseDir, unit, slug string) (string, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	safeUnit := sanitizeSegment(unit)
	safeSlug := sanitizeSegment(slug)
	target := filepath.Join(absBase, safeUnit, safeSlug+".md")
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("refusing to write outside %s", baseDir)
	}
	return absTarget, nil
}
