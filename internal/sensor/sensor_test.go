package sensor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// systemctl fails for a unit that is down as well as when it cannot ask. Only its words tell the difference.
func TestIsActiveTellsDownFromUnread(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for i, c := range []struct {
		out  string
		code int
		want string
		ok   bool
	}{
		{"active", 0, "active", true},
		{"inactive", 3, "inactive", true},
		{"failed", 3, "failed", true},
		{"activating", 3, "activating", true},
		{"unknown", 4, Unknown, false},
		{"", 1, Unknown, false}, // Failed to connect to bus
		{"", 0, Unknown, false},
	} {
		script := fmt.Sprintf("#!/bin/sh\nprintf '%s'\nexit %d\n", c.out, c.code)
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if got, err := (ExecSystemd{}).IsActive(context.Background(), "x.service"); got != c.want || (err == nil) != c.ok {
			t.Errorf("%d %q: %q %v", i, c.out, got, err)
		}
	}
	t.Setenv("PATH", t.TempDir())
	if got, err := (ExecSystemd{}).IsActive(context.Background(), "x.service"); got != Unknown || err == nil {
		t.Errorf("without systemctl: %q %v", got, err)
	}
}
