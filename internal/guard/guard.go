package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Decision is returned on stdout by `rhizod guard`.
type Decision struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

var (
	secretGlobs = []string{
		"/.ssh/",
		"/.ansible/vault",
		"/.hermes/.env",
		"/.hermes/auth.json",
		"/.claude/.credentials",
		"/.claude.json",
		"/.git-credentials",
		"/.netrc",
		"/etc/rhizod/tls/",
		"/etc/shadow",
		"/root/",
		"/environ",
	}

	secretTextRe = regexp.MustCompile(`(?i)/etc/rhizod/tls|\.ssh\b|\.ansible\b|vault_|/environ\b|\.hermes|\.env\b|\.claude\b|/etc/shadow|hostvars|\bid_(rsa|ed25519)\b`)

	destructiveRules = []struct {
		re  *regexp.Regexp
		why string
	}{
		{regexp.MustCompile(`(?:^|[;&|('"\n]\s*|\bsudo\s+(?:-\S+\s+)*)(?:/usr)?(?:/local)?(?:/s?bin/)?(?:reboot|shutdown|poweroff|halt|kexec)\b`), "reboots belong to the maintenance window"},
		{regexp.MustCompile(`\bsystemctl\s+(?:-\S+\s+)*(?:reboot|poweroff|halt|kexec|soft-reboot)\b`), "reboots belong to the maintenance window"},
		{regexp.MustCompile(`(?:^|[;&|('"\n]\s*|\bsudo\s+(?:-\S+\s+)*)(?:/usr)?(?:/local)?(?:/s?bin/)?(?:mkfs\S*|wipefs|fdisk|sgdisk|dd)\b`), "it can destroy data"},
		{regexp.MustCompile(`\b(?:zfs|zpool)\s+destroy\b|\bzfs\s+rollback\b`), "it can destroy data"},
		{regexp.MustCompile(`\bincus\s+(?:rm|delete|rebuild)\b|\bincus\s+(?:snapshot|storage|image|network|project)\s+.*\b(?:rm|delete|restore)\b`), "it can destroy data"},
		{regexp.MustCompile(`\b(?:docker|podman)\s+(?:volume\s+(?:rm|prune)|system\s+prune)\b`), "it can destroy data"},
		{regexp.MustCompile(`\b(?:dnf|yum|apt|apt-get|pkg)\s+(?:-\S+\s+)*(?:remove|erase|autoremove|purge|delete)\b`), "agents never remove packages"},
		{regexp.MustCompile(`(?:^|[;&|('"\n]\s*|\bsudo\s+(?:-\S+\s+)*)rm\s+(?:-\S+\s+)*(?:--\s+)?(?:/|~/?|\*|/(?:etc|home|var|usr|boot|opt|srv|root)/?)(?:\*)?(?:\s|['"]|$)`), "it can destroy data"},
	}

	// protectedPrefixes are paths in the repository that agents never write, besides vault files. What runs by itself is
	// built in. Protect adds the paths of a site.
	protectedPrefixes = []string{".git/", ".github/", ".gitea/", ".forgejo/", ".gitlab-ci.yml/"}

	dollarExpandRe = regexp.MustCompile(`\$[A-Za-z0-9_{(@*#$!\-'"]`)
)

// Protect adds files or directories, relative to the root of the repository, that agents never write.
func Protect(paths ...string) error {
	for _, p := range paths {
		clean := filepath.ToSlash(filepath.Clean(p))
		if strings.TrimSpace(p) == "" || clean == "." || filepath.IsAbs(p) || clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("protected path %q must be relative to the repository and inside it", p)
		}
		protectedPrefixes = append(protectedPrefixes, clean+"/")
	}
	return nil
}

// SplitCommand tokenizes a shell command line into simple command word slices,
// rejecting constructs that cannot be statically vetted ($VAR, $(...), backticks, here-docs, process substitution).
func SplitCommand(command string) ([][]string, error) {
	var segs [][]string
	var seg []string
	var buf strings.Builder
	have := false

	endWord := func() {
		if have {
			seg = append(seg, buf.String())
			buf.Reset()
			have = false
		}
	}
	endSeg := func() {
		endWord()
		if len(seg) > 0 {
			segs = append(segs, seg)
			seg = nil
		}
	}

	n := len(command)
	for i := 0; i < n; {
		c := command[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(command[i+1:], '\'')
			if j < 0 {
				return nil, fmt.Errorf("unbalanced quotes")
			}
			buf.WriteString(command[i+1 : i+1+j])
			have = true
			i = i + 1 + j + 1
		case c == '"':
			have = true
			i++
			closed := false
			for i < n {
				ch := command[i]
				if ch == '"' {
					i++
					closed = true
					break
				}
				if ch == '\\' && i+1 < n && strings.ContainsRune("$`\"\\\n", rune(command[i+1])) {
					if command[i+1] != '\n' {
						buf.WriteByte(command[i+1])
					}
					i += 2
					continue
				}
				if ch == '`' {
					return nil, fmt.Errorf("no backticks: run the inner command on its own first")
				}
				if ch == '$' && i+1 < n && dollarExpandRe.MatchString(command[i:i+2]) {
					return nil, fmt.Errorf("no shell variables or $(...): write values out explicitly")
				}
				buf.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unbalanced quotes")
			}
		case c == '\\':
			if i+1 < n && command[i+1] != '\n' {
				buf.WriteByte(command[i+1])
				have = true
			}
			i += 2
		case c == '`':
			return nil, fmt.Errorf("no backticks: run the inner command on its own first")
		case c == '$':
			if i+1 < n && dollarExpandRe.MatchString(command[i:i+2]) {
				return nil, fmt.Errorf("no shell variables or $(...): write values out explicitly")
			}
			buf.WriteByte(c)
			have = true
			i++
		case c == '<' || c == '>':
			if strings.HasPrefix(command[i:], "<<") {
				return nil, fmt.Errorf("no here-documents")
			}
			if strings.HasPrefix(command[i:], "<(") || strings.HasPrefix(command[i:], ">(") {
				return nil, fmt.Errorf("no process substitution")
			}
			endWord()
			i++
			for i < n && strings.ContainsRune("<>&|", rune(command[i])) {
				i++
			}
		case strings.ContainsRune(";&|()\n", rune(c)):
			endSeg()
			i++
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
			i++
		default:
			buf.WriteByte(c)
			have = true
			i++
		}
	}
	endSeg()
	return segs, nil
}

func resolvePaths(word, cwd string) []string {
	if word == "" || len(word) > 4000 {
		return nil
	}
	w := word
	if strings.HasPrefix(w, "~/") || w == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			if w == "~" {
				w = home
			} else {
				w = filepath.Join(home, w[2:])
			}
		}
	}
	if !filepath.IsAbs(w) && cwd != "" {
		w = filepath.Join(cwd, w)
	}
	norm := filepath.Clean(w)
	paths := []string{norm}
	if matches, err := filepath.Glob(norm); err == nil {
		paths = append(paths, matches...)
	}
	var out []string
	seen := make(map[string]bool)
	for _, p := range paths {
		for _, cand := range []string{p, evalSymlinksSafe(p)} {
			if cand != "" && !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
			}
		}
	}
	return out
}

func evalSymlinksSafe(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err == nil {
		return filepath.Clean(r)
	}
	// Resolve parent directory if final path component does not exist yet.
	parent, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err == nil {
		return filepath.Join(parent, filepath.Base(p))
	}
	return ""
}

func isSecretPath(p string) bool {
	if p == "" {
		return false
	}
	check := p + "/"
	for _, pat := range secretGlobs {
		if strings.Contains(check, pat) {
			return true
		}
	}
	if strings.HasSuffix(p, "/vault.yml") || strings.HasSuffix(p, "/vault.yaml") {
		return true
	}
	return false
}

// CheckPath verifies that a file tool path does not touch secrets or protected T3 paths.
func CheckPath(path, cwd, repo string, write bool, allowedWrites ...string) string {
	for _, p := range resolvePaths(path, cwd) {
		if isSecretPath(p) {
			return fmt.Sprintf("%s holds secrets; not allowed", path)
		}
		if write && repo != "" {
			if isAllowedWrite(p, allowedWrites) {
				continue
			}
			cleanRepo := evalSymlinksSafe(repo)
			if cleanRepo == "" {
				cleanRepo = filepath.Clean(repo)
			}
			rel, err := filepath.Rel(cleanRepo, p)
			if err != nil || strings.HasPrefix(rel, "..") {
				if !strings.HasPrefix(p, "/tmp/") {
					return fmt.Sprintf("writes are limited to %s (and /tmp)", cleanRepo)
				}
				continue
			}
			rel = filepath.ToSlash(rel)
			if strings.HasSuffix(rel, "vault.yml") || strings.HasSuffix(rel, "vault.yaml") {
				return fmt.Sprintf("%s is a protected (T3) vault file", rel)
			}
			for _, pref := range protectedPrefixes {
				if rel == strings.TrimSuffix(pref, "/") || strings.HasPrefix(rel, pref) {
					return fmt.Sprintf("%s is a protected (T3) path", rel)
				}
			}
		}
	}
	return ""
}

func isAllowedWrite(p string, allowed []string) bool {
	for _, root := range allowed {
		clean := evalSymlinksSafe(root)
		if clean == "" {
			clean = filepath.Clean(root)
		}
		if p == clean || strings.HasPrefix(p, clean+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// CheckCommand checks whether a shell command violates secret, destructive, or policy guardrails.
func CheckCommand(command, cwd, repo string) string {
	segs, err := SplitCommand(command)
	if err != nil {
		return err.Error()
	}
	for _, words := range segs {
		if len(words) == 0 {
			continue
		}
		name := filepath.Base(words[0])
		if name == "cd" {
			target := ""
			if len(words) > 1 {
				target = words[1]
			} else if home, herr := os.UserHomeDir(); herr == nil {
				target = home
			}
			if r := resolvePaths(target, cwd); len(r) > 0 {
				cwd = r[0]
			}
			continue
		}
		for _, w := range words[1:] {
			parts := []string{w}
			if idx := strings.IndexByte(w, '='); idx >= 0 {
				parts = append(parts, w[idx+1:])
			}
			for _, part := range parts {
				for _, p := range resolvePaths(part, cwd) {
					if isSecretPath(p) {
						return fmt.Sprintf("%s holds secrets (keys, tokens or passwords); not allowed", part)
					}
				}
			}
		}
		joined := strings.Join(words, " ")
		candidates := append([]string{joined}, words[1:]...)
		if name == "ssh" && len(words) > 2 {
			candidates = append(candidates, strings.Join(words[2:], " "))
		}
		for _, rule := range destructiveRules {
			for _, cand := range candidates {
				if rule.re.MatchString(cand) {
					return fmt.Sprintf("not allowed for agents: %s", rule.why)
				}
			}
		}
		if name == "ssh" || name == "ansible" || name == "ansible-playbook" {
			if secretTextRe.MatchString(joined) {
				return "that remote command touches secrets (keys, vault, tokens); not allowed"
			}
		}
		if name == "git" && strings.Contains(joined, "push") {
			if strings.Contains(joined, "--force") || strings.Contains(joined, "--no-verify") || strings.Contains(joined, " -f") {
				return "no force-push and no skipping pre-push checks"
			}
		}
	}
	return ""
}

// EvaluateToolPayload evaluates a JSON tool-call hook payload (fail-closed).
func EvaluateToolPayload(tool string, input map[string]any, cwd, repo, mode string, allowedWrites ...string) Decision {
	for _, k := range []string{"path", "file_path"} {
		// Pi removes a leading @, so the path checked here would not be the path that is used.
		if p, _ := input[k].(string); strings.HasPrefix(p, "@") || strings.HasPrefix(p, "file:") {
			return Decision{Decision: "block", Reason: "rhizod guard: write the path without a prefix"}
		}
	}
	switch tool {
	case "terminal", "bash", "Bash":
		cmd, _ := input["command"].(string)
		if workdir, _ := input["workdir"].(string); workdir != "" {
			if filepath.IsAbs(workdir) {
				cwd = workdir
			} else {
				cwd = filepath.Join(cwd, workdir)
			}
		}
		if why := CheckCommand(cmd, cwd, repo); why != "" {
			return Decision{Decision: "block", Reason: "rhizod guard: " + why}
		}
	case "read_file", "read", "Read", "search_files", "grep", "Grep", "glob", "Glob":
		p, _ := input["path"].(string)
		if p == "" {
			p, _ = input["file_path"].(string)
		}
		if why := CheckPath(p, cwd, repo, false, allowedWrites...); why != "" {
			return Decision{Decision: "block", Reason: "rhizod guard: " + why}
		}
	case "write_file", "write", "Write", "edit", "Edit", "patch":
		if mode == "chat" {
			return Decision{Decision: "block", Reason: "rhizod guard: chat mode is read-only"}
		}
		p, _ := input["path"].(string)
		if p == "" {
			p, _ = input["file_path"].(string)
		}
		if why := CheckPath(p, cwd, repo, true, allowedWrites...); why != "" {
			return Decision{Decision: "block", Reason: "rhizod guard: " + why}
		}
	default:
		if tool == "" {
			return Decision{Decision: "block", Reason: "rhizod guard: missing tool name"}
		}
		return Decision{Decision: "block", Reason: "rhizod guard: tool not allowed: " + tool}
	}
	return Decision{}
}
