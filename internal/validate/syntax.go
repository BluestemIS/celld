// Package validate performs lightweight, read-only local syntax checks on
// candidate config files before a T2 CHANGE proposal enters cross-HV review.
package validate

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// CheckFile validates content according to path's file extension.
// Returns nil for unrecognized extensions or valid syntax.
func CheckFile(path string, content []byte) error {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	switch ext {
	case ".yaml", ".yml":
		var v any
		if err := yaml.Unmarshal(content, &v); err != nil {
			return fmt.Errorf("invalid yaml in %s: %w", path, err)
		}
		return nil
	case ".json":
		if !json.Valid(content) {
			return fmt.Errorf("invalid json in %s", path)
		}
		return nil
	case ".service", ".timer", ".socket", ".conf":
		return checkINI(path, string(content))
	default:
		return nil
	}
}

func checkINI(path, body string) error {
	hasSection := false
	for i, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") || len(line) < 3 {
				return fmt.Errorf("invalid section header in %s line %d: %q", path, i+1, line)
			}
			hasSection = true
			continue
		}
		if !strings.Contains(line, "=") {
			return fmt.Errorf("expected key=value in %s line %d: %q", path, i+1, line)
		}
	}
	if strings.HasSuffix(strings.ToLower(path), ".service") && !hasSection {
		return fmt.Errorf("systemd unit %s has no [Section] header", path)
	}
	return nil
}
