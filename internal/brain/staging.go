package brain

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BluestemIS/rhizod/internal/redact"
)

// A session sees only copies, in a directory of its own that is removed when it ends:
//
//	evidence/  what the node has collected about the unit
//	files/     copies of managed files, which it may edit
//
// It has no tool that runs a command. The node looks at the edited copies afterwards.

// File is a file for a session. Path names the original.
type File struct{ Path, Content string }

const (
	evidenceDir = "evidence"
	filesDir    = "files"
	maxChanged  = 32 << 10 // more than that the executor does not write
	marker      = "[REDACTED:"
)

//go:embed guard.ts
var guardExtension string

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._/-]`)

type staging struct {
	dir   string
	files []File
	names []string // of the copies in files, relative to dir
	notes []string // of the evidence, relative to dir
}

func newStaging(parent string, inc Incident, red *redact.Scrubber) (*staging, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "session-")
	if err != nil {
		return nil, err
	}
	s := &staging{dir: dir, files: inc.Files}
	used := map[string]bool{}
	put := func(sub string, f File) (string, error) {
		// Clean with a leading slash, so that no name leaves sub.
		name := filepath.Join(sub, unsafeName.ReplaceAllString(filepath.Clean("/"+f.Path), "_"))
		if used[name] {
			return "", fmt.Errorf("two files are called %s", name)
		}
		used[name] = true
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		return name, os.WriteFile(path, []byte(f.Content), 0o600)
	}
	for _, f := range inc.Evidence {
		f.Content = red.Text("llm", f.Content) // whole: the session reads it in parts, and a part can hide what a secret is
		name, perr := put(evidenceDir, f)
		s.notes, err = append(s.notes, name), errors.Join(err, perr)
	}
	for _, f := range inc.Files {
		name, perr := put(filesDir, f)
		s.names, err = append(s.names, name), errors.Join(err, perr)
	}
	if err != nil {
		s.remove()
		return nil, err
	}
	return s, nil
}

func (s *staging) remove() { _ = os.RemoveAll(s.dir) }

// changes gives the new content of the copies that the session has edited, by the path of the original.
func (s *staging) changes() (map[string]string, error) {
	out := map[string]string{}
	for i, f := range s.files {
		path := filepath.Join(s.dir, s.names[i])
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() || fi.Size() > maxChanged && fi.Size() != int64(len(f.Content)) {
			return nil, fmt.Errorf("%s is no regular file, or too large", s.names[i])
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if string(data) == f.Content {
			continue
		}
		// The model sees secrets masked. It must not write the mask into the file.
		if strings.Count(string(data), marker) > strings.Count(f.Content, marker) {
			return nil, fmt.Errorf("the change of %s would replace a secret by its mask", f.Path)
		}
		out[f.Path] = string(data)
	}
	return out, nil
}

// writeGuard writes the extension that checks each tool call, outside of what the session can read.
func writeGuard(agentHome, rhizod, dir string) (string, error) {
	if rhizod == "" {
		var err error
		if rhizod, err = os.Executable(); err != nil {
			return "", err
		}
	}
	command, err := json.Marshal([]string{rhizod, "guard", "--mode", "session", "--dir", dir})
	if err != nil {
		return "", err
	}
	path := filepath.Join(agentHome, "guard.ts")
	return path, os.WriteFile(path, []byte(strings.Replace(guardExtension, "__COMMAND__", string(command), 1)), 0o600)
}
