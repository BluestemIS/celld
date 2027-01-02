package memory

import (
	"regexp"
	"sort"
	"strings"

	"github.com/BluestemIS/rhizod/internal/probe"
	"github.com/BluestemIS/rhizod/internal/redact"
)

const maxErrorSigBytes = 512

var (
	errorLineRe = regexp.MustCompile(`(?i)\b(error|fatal|panic|failed|failure|denied|refused|oom|out of memory|killed|exit-code|status=[1-9]|http\s+5\d\d|5\d\d\s+internal|timeout|timed out|corrupt|segfault|address already in use|permission denied|no such file|lock file)\b`)

	// Noise normalizers applied to extracted error lines so recurring failures embed closely.
	isoTimestampRe    = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	syslogTimestampRe = regexp.MustCompile(`^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+`)
	uuidRe            = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexAddrRe         = regexp.MustCompile(`\b0x[0-9a-fA-F]{4,}\b`)
	pidBracketRe      = regexp.MustCompile(`\[\d+\]`)
	pidKVRe           = regexp.MustCompile(`(?i)\b(pid[=:\s]+)\d+\b`)
	ephemeralPortRe   = regexp.MustCompile(`:([3-6]\d{4})\b`)
	multiSpaceRe      = regexp.MustCompile(`\s+`)
)

// ExtractErrorSig derives a normalized, redacted, length-bounded error signature from
// failure detail and collected unit evidence (status.txt, journal.txt, log tails).
// Falls back to the redacted detail when no high-signal error lines match.
func ExtractErrorSig(detail string, evidence map[string]string) string {
	const maxLines = 4
	var selected []string
	seen := make(map[string]bool)

	// Prefer status.txt and journal.txt first, then remaining evidence files in sorted order.
	order := orderedEvidenceKeys(evidence)
	for _, key := range order {
		if len(selected) >= maxLines {
			break
		}
		text := evidence[key]
		if text == "" {
			continue
		}
		lines := strings.Split(text, "\n")
		// Scan from tail so the most recent error lines take priority.
		for i := len(lines) - 1; i >= 0 && len(selected) < maxLines; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" || strings.HasPrefix(line, "[beginning left out]") {
				continue
			}
			if !errorLineRe.MatchString(line) {
				continue
			}
			norm := normalizeSigLine(line)
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			selected = append(selected, norm)
		}
	}

	var raw string
	if len(selected) > 0 {
		// Reverse back to chronological order (oldest -> newest) for readability.
		for i, j := 0, len(selected)-1; i < j; i, j = i+1, j-1 {
			selected[i], selected[j] = selected[j], selected[i]
		}
		raw = strings.Join(selected, " | ")
	} else {
		raw = strings.TrimSpace(detail)
	}
	redacted := redact.Default.Text("memory", raw)
	return probe.Clip(redacted, maxErrorSigBytes)
}

func orderedEvidenceKeys(evidence map[string]string) []string {
	if len(evidence) == 0 {
		return nil
	}
	preferred := []string{"status.txt", "journal.txt"}
	keys := make([]string, 0, len(evidence))
	used := make(map[string]bool, len(preferred))
	for _, p := range preferred {
		if _, ok := evidence[p]; ok {
			keys = append(keys, p)
			used[p] = true
		}
	}
	var rest []string
	for k := range evidence {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(keys, rest...)
}

func normalizeSigLine(line string) string {
	s := syslogTimestampRe.ReplaceAllString(line, "")
	s = isoTimestampRe.ReplaceAllString(s, "<ts>")
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = hexAddrRe.ReplaceAllString(s, "<addr>")
	s = pidBracketRe.ReplaceAllString(s, "[<pid>]")
	s = pidKVRe.ReplaceAllString(s, "${1}<pid>")
	s = ephemeralPortRe.ReplaceAllString(s, ":<port>")
	s = multiSpaceRe.ReplaceAllString(strings.TrimSpace(s), " ")
	return s
}
