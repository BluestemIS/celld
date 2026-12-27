package guard

import "testing"

func TestProtect(t *testing.T) {
	old := protectedPrefixes
	defer func() { protectedPrefixes = old }()
	repo := t.TempDir()
	if why := CheckPath("hosts/edge/pf.conf", repo, repo, true); why != "" {
		t.Fatalf("blocked before Protect: %s", why)
	}
	if err := Protect("hosts/edge/", "site.yml"); err != nil {
		t.Fatal(err)
	}
	for p, blocked := range map[string]bool{"hosts/edge/pf.conf": true, "hosts/edge": true, "site.yml": true, "hosts/edge2/pf.conf": false, "site.yml.md": false} {
		if why := CheckPath(p, repo, repo, true); (why != "") != blocked {
			t.Errorf("%s: %q", p, why)
		}
	}
	for _, p := range []string{"", ".", "/etc", "..", "../x", "a/../.."} {
		if err := Protect(p); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}
