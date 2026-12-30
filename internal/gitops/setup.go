package gitops

import (
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/envelope"
)

// What a role needs for GitOps, as it is named in the metrics.
const (
	PartSigningKey  = "signing_key"
	PartTrustedKeys = "trusted_keys"
	PartSeenFile    = "seen_file"
	PartRepo        = "repo"
)

// setupInterval is the time between two checks of the files.
const setupInterval = 30 * time.Second

// Part is one thing that a role needs, and how to find out whether it can be used without changing it.
type Part struct {
	Name  string
	Check func() error
}

// Files are the parts that every role with a signing key has.
func Files(keyFile, trustedKeysFile, seenFile string) []Part {
	return []Part{
		{PartSigningKey, func() error { _, err := LoadPrivateKey(keyFile); return err }},
		{PartTrustedKeys, func() error {
			ts, err := LoadTrustStore(trustedKeysFile)
			if err == nil && len(ts.Hosts) == 0 {
				err = errors.New("it names no host")
			}
			return err
		}},
		{PartSeenFile, func() error { return envelope.CheckMemory(seenFile) }},
	}
}

// Setup checks the parts in every mode, so that a mistake is found before the role may act. It only reads. A nil Setup
// has nothing to check. It is not safe for parallel use.
type Setup struct {
	parts   []Part
	logged  map[string]bool
	missing map[string]bool // what this process goes without until it starts again, even if the file is repaired
	checked time.Time
	text    string
}

func NewSetup(parts ...Part) *Setup {
	s := &Setup{parts: parts, logged: map[string]bool{}, missing: map[string]bool{}}
	for _, p := range parts {
		s.report(p.Name, p.Check())
	}
	return s
}

func (s *Setup) report(part string, err error) {
	if err != nil && !s.logged[part] {
		s.logged[part] = true
		log.Printf("rhizod gitops: %s cannot be used, no GitOps with it: %v", part, err)
	}
}

// Lost notes that the role has tried to open part for its work, with this result.
func (s *Setup) Lost(part string, err error) {
	s.missing[part] = err != nil
	s.report(part, err)
}

// Metrics reports each part, also in observe mode, where nothing else opens these files.
func (s *Setup) Metrics(role string, now time.Time) string {
	if s == nil {
		return ""
	}
	if s.text != "" && now.Sub(s.checked) < setupInterval {
		return s.text
	}
	var b strings.Builder
	// These words name the node, which had this metric first. node_exporter drops the metric from all but one
	// file of a host if the help texts differ, and two services of a host can have different releases for a while.
	b.WriteString("# HELP rhizod_setup_usable 0 if the node cannot use a file that GitOps needs.\n# TYPE rhizod_setup_usable gauge\n")
	for _, p := range s.parts {
		ok := 1
		if s.missing[p.Name] || p.Check() != nil {
			ok = 0
		}
		fmt.Fprintf(&b, "rhizod_setup_usable{role=%q,part=%q} %d\n", role, p.Name, ok)
	}
	s.checked, s.text = now, b.String()
	return s.text
}

// checkRepo tells whether this user could commit to the repository at dir. It changes nothing: no command here
// refreshes the index.
func checkRepo(dir string) error {
	if dir == "" {
		return errors.New("repo_dir is not set")
	}
	git := func(args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) { // for example that the repository belongs to somebody else
				err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
			}
			return "", fmt.Errorf("git %s: %w", args[0], err)
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := git("rev-parse", "--verify", "HEAD"); err != nil {
		return err
	}
	// Something that nobody has committed, for example after a crash, stands in the way of the next change.
	if left, err := git("--no-optional-locks", "status", "--porcelain", "--untracked-files=no"); err != nil {
		return err
	} else if left != "" {
		return fmt.Errorf("changes that are not committed: %s", left)
	}
	if _, err := git("var", "GIT_COMMITTER_IDENT"); err != nil { // without a name there is no commit
		return err
	}
	gitDir, err := git("rev-parse", "--absolute-git-dir")
	if err != nil {
		return err
	}
	for _, d := range []string{dir, filepath.Join(dir, "hosts"), gitDir, filepath.Join(gitDir, "objects"), filepath.Join(gitDir, "refs", "heads")} {
		// Git appends to the log of HEAD, everything else is replaced.
		if err := durable.Writable(filepath.Join(d, "x"), filepath.Join(gitDir, "logs", "HEAD")); err != nil {
			return err
		}
	}
	return nil
}
