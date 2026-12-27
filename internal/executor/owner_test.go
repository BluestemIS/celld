package executor

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A file such as root:nginx 0640 must stay readable for its program.
func TestWrittenFileKeepsItsGroup(t *testing.T) {
	groups, _ := os.Getgroups()
	other := -1
	for _, g := range groups {
		if g != os.Getegid() {
			other = g
		}
	}
	if other < 0 {
		t.Skip("this user has one group only")
	}
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, -1, other); err != nil {
		t.Fatal(err)
	}
	if err := writeFileNoSymlink(path, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || int(fi.Sys().(*syscall.Stat_t).Gid) != other || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %+v", err, fi)
	}
}

// Without a mode in the policy a private file stays private.
func TestWrittenFileKeepsItsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ perm, want os.FileMode }{{0, 0o600}, {0o640, 0o640}, {0, 0o640}} {
		if err := writeFileNoSymlink(path, []byte("new"), c.perm); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != c.want {
			t.Errorf("%o: %v %v", c.perm, fi.Mode(), err)
		}
	}
}

func TestPolicyWithWrongModeIsRefusedAtTheStart(t *testing.T) {
	for mode, ok := range map[string]bool{"": true, "0640": true, "enforce": false, "0": false, "4755": false} {
		_, err := NewServer(Config{Host: "node1", SocketPath: "/tmp/x", AllowedUIDs: []uint32{1}, TrustedKeys: "x",
			AllowFiles: []FilePolicy{{LocalPath: "/etc/a", RepoPath: "hosts/node1/a", Mode: mode}}}, Deps{})
		if refused := err != nil && strings.Contains(err.Error(), "not a file mode"); refused == ok {
			t.Errorf("%q: %v", mode, err)
		}
	}
}
