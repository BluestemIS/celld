package kb

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
)

// NewTemplate creates a blank draft Markdown KB entry for a manual/Tier-3 operator fix.
func NewTemplate(dir, unit, title string, force bool) (string, error) {
	if strings.TrimSpace(unit) == "" || strings.TrimSpace(title) == "" {
		return "", fmt.Errorf("unit and title are required")
	}
	slug := sanitizeSegment(title)
	target, err := safeTargetPath(dir, unit, slug)
	if err != nil {
		return "", err
	}
	if !force {
		if _, err := os.Stat(target); err == nil {
			return "", fmt.Errorf("%s already exists (pass -force to overwrite)", target)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	e := Entry{
		Frontmatter: Frontmatter{
			ID:            fmt.Sprintf("kb-%s-%s", sanitizeSegment(unit), slug),
			SchemaVersion: memory.CurrentSchemaVersion,
			Title:         strings.TrimSpace(title),
			Status:        StatusDraft,
			Units:         []string{strings.TrimSpace(unit)},
			Verdict:       "MANUAL",
			Symptoms:      []string{"<paste normalized error line here>"},
			Tags:          []string{},
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		Problem:      "Describe the observed symptoms and failure conditions.",
		RootCause:    "Describe the underlying root cause.",
		Fix:          "Describe the verified remediation steps.",
		Verification: "Describe how to confirm the service stays healthy.",
	}
	data, err := Render(e)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return "", err
	}
	return target, nil
}

// Promote fetches an episodic antibody from Qdrant, redacts all fields, and writes a draft
// Markdown KB entry under dir/<unit>/<slug>.md.
func Promote(ctx context.Context, mc *memory.Client, scrubber *redact.Scrubber, antibodyID, dir string, force bool) (string, error) {
	if mc == nil {
		return "", fmt.Errorf("memory client is not configured")
	}
	if scrubber == nil {
		scrubber = redact.Default
	}
	ab, err := mc.Get(ctx, antibodyID)
	if err != nil {
		return "", fmt.Errorf("get antibody %s: %w", antibodyID, err)
	}
	unit := strings.TrimSpace(ab.Unit)
	if unit == "" && len(ab.Units) > 0 {
		unit = strings.TrimSpace(ab.Units[0])
	}
	if unit == "" {
		unit = "general"
	}
	title := strings.TrimSpace(ab.Title)
	if title == "" {
		if rc := strings.TrimSpace(ab.RootCause); rc != "" {
			title = rc
		} else {
			title = fmt.Sprintf("%s failure (%s)", unit, ab.ID)
		}
	}
	title = scrubber.Text("memory", title)
	slug := sanitizeSegment(ab.ID)
	target, err := safeTargetPath(dir, unit, slug)
	if err != nil {
		return "", err
	}
	if !force {
		if _, err := os.Stat(target); err == nil {
			return "", fmt.Errorf("%s already exists (pass -force to overwrite)", target)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	var symptoms []string
	if sig := strings.TrimSpace(ab.ErrorSig); sig != "" {
		symptoms = append(symptoms, scrubber.Text("memory", sig))
	}
	verdict := strings.ToUpper(strings.TrimSpace(ab.Verdict))
	if !validVerdicts[verdict] {
		verdict = "NEEDS HUMAN"
	}
	problem := scrubber.Text("memory", ab.ErrorSig)
	rootCause := scrubber.Text("memory", ab.RootCause)
	fix := scrubber.Text("memory", ab.FixSummary)
	if diff := strings.TrimSpace(ab.DiffSummary); diff != "" {
		if fix != "" {
			fix += "\n\n```diff\n" + scrubber.Text("memory", diff) + "\n```"
		} else {
			fix = "```diff\n" + scrubber.Text("memory", diff) + "\n```"
		}
	}
	var managedFiles []string
	for _, f := range ab.ChangedFiles {
		managedFiles = append(managedFiles, scrubber.Text("memory", f))
	}
	e := Entry{
		Frontmatter: Frontmatter{
			ID:             fmt.Sprintf("kb-%s-%s", sanitizeSegment(unit), slug),
			SchemaVersion:  memory.CurrentSchemaVersion,
			Title:          title,
			Status:         StatusDraft,
			Units:          []string{scrubber.Text("memory", unit)},
			Verdict:        verdict,
			ManagedFiles:   managedFiles,
			Symptoms:       symptoms,
			Tags:           append([]string(nil), ab.Tags...),
			SourceIncident: ab.IncidentID,
			SourceAntibody: ab.ID,
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		Problem:      problem,
		RootCause:    rootCause,
		Fix:          fix,
		Verification: fmt.Sprintf("Restart %s (if changed) and confirm health probe passes.", unit),
	}
	data, err := Render(e)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return "", err
	}
	return target, nil
}
