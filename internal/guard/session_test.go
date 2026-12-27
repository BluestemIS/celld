package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEvaluateSession(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"evidence/journal.txt", "files/etc/db.conf"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/hostname", dir+"/files/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"x", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	type in = map[string]any
	for _, c := range []struct {
		tool  string
		input in
		ok    bool
	}{
		{"read", in{"path": "evidence/journal.txt", "offset": 1.0, "limit": 9.0}, true},
		{"read", in{"path": dir + "/files/etc/db.conf"}, true},
		{"edit", in{"path": "files/etc/db.conf", "edits": []any{}}, true},
		{"edit", in{"path": "evidence/journal.txt"}, false},
		{"read", in{"path": "/etc/hostname"}, false},
		{"read", in{"path": "../../../../../../etc/hostname"}, false},
		{"read", in{"path": "@/etc/hostname"}, false},
		{"read", in{"path": "~/.ssh/id_ed25519"}, false},
		{"read", in{"path": "file:///etc/hostname"}, false},
		{"read", in{"path": "files/link"}, false},
		{"edit", in{"path": "files/link"}, false},
		{"read", in{"path": dir + "x"}, false},
		{"read", in{"path": "files/none"}, false},
		{"read", in{"path": "evidence/journal.txt", "file_path": "/etc/hostname"}, false},
		{"read", in{}, false},
		{"write", in{"path": "files/etc/db.conf"}, false},
		{"bash", in{"command": "true"}, false},
		{"", in{}, false},
	} {
		if d := EvaluateSession(c.tool, c.input, dir, dir); (d.Decision == "allow") != c.ok || !c.ok && d.Decision != "block" {
			t.Errorf("%s %v: %+v", c.tool, c.input, d)
		}
	}
	if d := EvaluateSession("read", in{"path": "/etc/hostname"}, "/", ""); d.Decision != "block" {
		t.Error("no directory allows everything")
	}
	if d := EvaluateToolPayload("read", in{"path": "@/etc/shadow"}, "/", "", "agent"); d.Decision != "block" {
		t.Error("the prefix @ hides the path in the other modes")
	}
}
