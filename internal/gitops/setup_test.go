package gitops

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
	"github.com/BluestemIS/rhizod/internal/nervous"
)

// tree lists dir with sizes and times, to see whether anything has touched it.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err == nil {
			fmt.Fprintln(&b, p, fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func want(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+text, "\n"+l+"\n") {
			t.Errorf("no %s in\n%s", l, text)
		}
	}
}

// The Steward and the reviewer report the mesh, the pause switch and their files, in observe mode too.
func TestStewardAndReviewerReport(t *testing.T) {
	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "mgmt1"})
	defer stop()
	dir := t.TempDir()
	repo := initTestRepo(t, dir)
	key, trusted, seen := filepath.Join(dir, "k"), filepath.Join(dir, "trusted.yaml"), filepath.Join(dir, "state", "seen.log")
	pub, err := GenerateKeypair(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trusted, []byte("hosts: [{host: node1, hypervisor: hv1, pubkey: "+pub+", roles: [node]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(seen), 0o700); err != nil {
		t.Fatal(err)
	}
	sw := controltest.New(t)
	// start gives the metrics of a new process of role.
	start := func(role string, mode authority.Mode) (*nervous.Client, func() string) {
		t.Helper()
		nc, err := nervous.Connect(nervous.Config{Gate: authority.New(role, mode), URL: url, CAFile: ca, CertFile: certs["mgmt1"][0], KeyFile: certs["mgmt1"][1], Control: sw.Host()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		if role == "reviewer" {
			cfg := ReviewConfig{KeyFile: key, TrustedKeysFile: trusted, SeenFile: seen}
			r, err := NewReviewer("mgmt1", "hv2", cfg, nc, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(r.Guard().Close)
			return nc, ReviewerMetrics(cfg, nc, r)
		}
		st, err := NewSteward(StewardConfig{Host: "mgmt1", KeyFile: key, TrustedKeysFile: trusted, SeenFile: seen, RepoDir: repo, MetricsFile: "x"}, nc, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Guard().Close)
		return nc, st.Metrics
	}
	setup := func(role, part string, ok int) string {
		return fmt.Sprintf("rhizod_setup_usable{role=%q,part=%q} %d", role, part, ok)
	}

	for role, parts := range map[string][]string{"steward": {"signing_key", "trusted_keys", "seen_file", "repo"}, "reviewer": {"signing_key", "trusted_keys", "seen_file"}} {
		t.Run(role, func(t *testing.T) {
			before := tree(t, dir)
			nc, metrics := start(role, authority.Observe)
			m := metrics()
			want(t, m, "rhizod_"+role+"_nats_connected 1", fmt.Sprintf("rhizod_control_usable{role=%q} 1", role), fmt.Sprintf("rhizod_authority_mode{role=%q,mode=\"observe\"} 1", role))
			want(t, m, "# HELP rhizod_setup_usable 0 if the node cannot use a file that GitOps needs.") // the same in every role, or node_exporter drops it
			if role == "steward" {
				want(t, m, "rhizod_steward_up 1")
			}
			for _, p := range parts {
				want(t, m, setup(role, p, 1))
			}
			if after := tree(t, dir); after != before {
				t.Errorf("looking has changed something:\n%s\n%s", before, after)
			}
			nc.Close()
			for end := time.Now().Add(5 * time.Second); nc.Connected() && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			}
			want(t, metrics(), "rhizod_"+role+"_nats_connected 0")

			for part, path := range map[string]string{"signing_key": key, "trusted_keys": trusted, "seen_file": seen, "repo": filepath.Join(repo, ".git", "HEAD")} {
				if part == "repo" && role != "steward" {
					continue
				}
				good, readErr := os.ReadFile(path)
				if err := os.WriteFile(path, []byte("{ damaged\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				_, metrics := start(role, authority.Observe)
				m := metrics()
				for _, p := range parts {
					ok := 1
					if p == part {
						ok = 0
					}
					want(t, m, setup(role, p, ok))
				}
				if readErr != nil {
					_ = os.Remove(path)
				} else if err := os.WriteFile(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, metrics = start(role, authority.Enforce)
			for _, p := range parts {
				want(t, metrics(), setup(role, p, 1))
			}
		})
	}
}

// Without metrics_file nothing is checked, as before.
func TestStewardWithoutMetrics(t *testing.T) {
	url, ca, certs, stop := setupMTLSBroker(t, []string{"broker", "mgmt1"})
	defer stop()
	nc, err := nervous.Connect(nervous.Config{Gate: authority.New("steward", authority.Observe), URL: url, CAFile: ca, CertFile: certs["mgmt1"][0], KeyFile: certs["mgmt1"][1]})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if st, err := NewSteward(StewardConfig{Host: "mgmt1"}, nc, nil); err != nil || st.files != nil {
		t.Errorf("%v %v", st, err)
	}
}

func TestCheckRepo(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	repo := initTestRepo(t, t.TempDir())
	if err := checkRepo(repo); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"not set": "", "none": filepath.Join(repo, "none"), "no repository": t.TempDir()} {
		if checkRepo(dir) == nil {
			t.Errorf("%s: usable", name)
		}
	}
	conf := filepath.Join(repo, "hosts/node1/db.conf")
	was, _ := os.ReadFile(conf)
	_ = os.WriteFile(conf, []byte("X=1\n"), 0o644)
	if checkRepo(repo) == nil {
		t.Error("a change is not committed and the repository is usable")
	}
	_ = os.WriteFile(conf, was, 0o644)
	if os.Getuid() == 0 {
		t.Skip("root may write everywhere")
	}
	for _, d := range []string{"", "hosts", ".git", ".git/objects", ".git/refs/heads"} {
		p := filepath.Join(repo, d)
		if err := os.Chmod(p, 0o500); err != nil {
			t.Fatal(err)
		}
		if checkRepo(repo) == nil {
			t.Errorf("%q cannot be written and the repository is usable", d)
		}
		_ = os.Chmod(p, 0o700)
	}
	log := filepath.Join(repo, ".git/logs/HEAD")
	_ = os.Chmod(log, 0o400)
	if checkRepo(repo) == nil {
		t.Error("the log of HEAD cannot be written and the repository is usable")
	}
}
