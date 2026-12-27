package hyper

import (
	"context"
	"testing"
)

// Without a backup job nobody is asked for one, and that is no reason to stay up. A job with a name must exist.
func TestNoBackupUnit(t *testing.T) {
	s, _ := machine(t)
	s.backup = ""
	if f := s.Read(context.Background()); f.Backup != "" || len(f.Unknown) != 0 {
		t.Errorf("no unit: %q %v", f.Backup, f.Unknown)
	}
	s.backup = "other.service"
	if f := s.Read(context.Background()); len(f.Unknown) != 1 {
		t.Errorf("a unit that nobody knows: %v", f.Unknown)
	}
}
