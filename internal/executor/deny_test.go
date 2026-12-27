package executor

import "testing"

func TestDenyListsOfTheSite(t *testing.T) {
	s, err := NewServer(Config{Host: "node1", AllowedUIDs: []uint32{1000}, DenyUnits: []string{"watchdog"},
		DenyPaths: []string{"/etc/watchdog/", "/etc/one.conf"}}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	for unit, want := range map[string]bool{"watchdog.service": true, "Watchdog-net.service": true, "sshd.service": true, "app.service": false} {
		if got := s.protectedUnit(unit); got != want {
			t.Errorf("unit %s: protected=%v", unit, got)
		}
	}
	for p, want := range map[string]bool{"/etc/watchdog/a.conf": true, "/etc/watchdog": true, "/etc/one.conf": true, "/etc/sudoers": true,
		"/etc/watchdog2/a.conf": false, "/etc/one.conf.d/x": false, "/etc/app/../watchdog/a": true} {
		if got := s.protectedPath(p); got != want {
			t.Errorf("path %s: protected=%v", p, got)
		}
	}
	for name, c := range map[string]Config{"empty unit": {DenyUnits: []string{""}}, "relative path": {DenyPaths: []string{"etc/x"}}} {
		c.Host, c.AllowedUIDs = "node1", []uint32{1000}
		if _, err := NewServer(c, Deps{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
