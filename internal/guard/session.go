package guard

import (
	"path/filepath"
	"regexp"
	"strings"
)

// sessionPath has no characters that Pi treats in a special way, like a leading @ or ~, and no Unicode variants.
var sessionPath = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

var sessionTools = map[string]map[string]bool{
	"read": {"path": true, "offset": true, "limit": true},
	"edit": {"path": true, "edits": true, "oldText": true, "newText": true},
}

// EvaluateSession decides about a tool call of an AI session of a node. The session may read what the node has put into
// dir, and edit the copies in dir/files. It says "allow", so that no answer is never taken for a yes.
func EvaluateSession(tool string, input map[string]any, cwd, dir string) Decision {
	block := func(why string) Decision { return Decision{Decision: "block", Reason: "rhizod guard: " + why} }
	args, ok := sessionTools[tool]
	if !ok {
		return block("tool not allowed: " + tool)
	}
	for k := range input {
		if !args[k] {
			return block("unknown argument " + k)
		}
	}
	path, _ := input["path"].(string)
	if !sessionPath.MatchString(path) {
		return block("path is not plain")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil || !filepath.IsAbs(dir) {
		return block("the directory of the session is missing")
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return block("there is no such file in the directory of the session")
	}
	if tool == "edit" {
		root = filepath.Join(root, "files")
	}
	if !strings.HasPrefix(real, root+"/") {
		return block("only copies in the directory of the session can be used, and only those in files/ edited")
	}
	return Decision{Decision: "allow"}
}
