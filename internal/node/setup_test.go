package node

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/gitops"
)

// files lists dir with sizes and times, to see whether anything has touched it.
func files(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			fmt.Fprintln(&b, p, fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func setupConfig(t *testing.T, dir string) GitOpsConfig {
	t.Helper()
	g := GitOpsConfig{Enabled: true, PullEnabled: true, KeyFile: filepath.Join(dir, "k"), TrustedKeysFile: filepath.Join(dir, "trusted.yaml"), SeenFile: filepath.Join(dir, "state", "seen.log")}
	pub, err := gitops.GenerateKeypair(g.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.TrustedKeysFile, []byte("hosts: [{host: node1, hypervisor: hv1, pubkey: "+pub+", roles: [node]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(g.SeenFile), 0o700); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestSetupIsReported(t *testing.T) {
	for _, mode := range []authority.Mode{authority.Observe, authority.Enforce} {
		t.Run(string(mode), func(t *testing.T) {
			sys := &stubSys{state: "active"}
			base, nc, _, _ := newDurabilityTestNode(t, sys, mode)
			var out bytes.Buffer
			old := log.Writer()
			log.SetOutput(&out)
			defer log.SetOutput(old)
			// start gives the metrics of a new node after one round, and what it has logged.
			start := func(g GitOpsConfig) (c *Node, metrics, logged string) {
				t.Helper()
				cfg := base.cfg
				cfg.GitOps, cfg.MetricsFile = g, filepath.Join(t.TempDir(), "m.prom")
				out.Reset()
				c = New(cfg, nc, sys, nil)
				c.Tick(context.Background())
				c.Tick(context.Background())
				if c.guard != nil {
					t.Cleanup(c.guard.Close)
				}
				data, err := os.ReadFile(cfg.MetricsFile)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(data), `rhizod_unit_healthy{unit="demo-db.service"} 1`) || !strings.Contains(string(data), `rhizod_control_usable{role="serve"} 1`) {
					t.Errorf("the node does not watch its units:\n%s", data)
				}
				return c, string(data), out.String()
			}
			check := func(metrics, logged string, broken ...string) {
				t.Helper()
				for _, part := range []string{"signing_key", "trusted_keys", "seen_file"} {
					want, lines := 1, 0
					for _, b := range broken {
						if b == part {
							want, lines = 0, 1
						}
					}
					if s := fmt.Sprintf("rhizod_setup_usable{role=\"serve\",part=%q} %d\n", part, want); !strings.Contains(metrics, s) {
						t.Errorf("no %s in\n%s", s, metrics)
					}
					if n := strings.Count(logged, part+" cannot be used"); n != lines {
						t.Errorf("%s logged %d times, want %d:\n%s", part, n, lines, logged)
					}
				}
			}

			if _, m, _ := start(GitOpsConfig{}); strings.Contains(m, "rhizod_setup_usable") {
				t.Error("reported without GitOps")
			}

			dir := t.TempDir()
			g := setupConfig(t, dir)
			before := files(t, dir)
			c, m, l := start(g)
			check(m, l)
			if mode == authority.Observe && files(t, dir) != before {
				t.Errorf("the check has changed something:\n%s\n%s", before, files(t, dir))
			}
			if active := c.converger != nil; active != (mode == authority.Enforce) {
				t.Errorf("converger: %t", active)
			}

			for part, path := range map[string]string{"signing_key": g.KeyFile, "trusted_keys": g.TrustedKeysFile, "seen_file": g.SeenFile} {
				good, readErr := os.ReadFile(path)
				if err := os.WriteFile(path, []byte("{ damaged\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				c, m, l := start(g)
				check(m, l, part)
				if readErr != nil {
					_ = os.Remove(path)
				} else if err := os.WriteFile(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				// In enforce mode the node goes without the file until it starts again.
				want := "1"
				if mode == authority.Enforce {
					want = "0"
				}
				if m := c.files.Metrics("serve", time.Now().Add(time.Hour)); !strings.Contains(m, fmt.Sprintf("part=%q} %s\n", part, want)) {
					t.Errorf("after the repair of %s:\n%s", part, m)
				}
			}
			none := g
			none.KeyFile, none.TrustedKeysFile = "", filepath.Join(dir, "none")
			_, m, l = start(none)
			check(m, l, "signing_key", "trusted_keys")

			if os.Getuid() == 0 {
				return
			}
			_ = os.Remove(g.SeenFile)
			_ = os.Chmod(filepath.Dir(g.SeenFile), 0o500)
			defer os.Chmod(filepath.Dir(g.SeenFile), 0o700)
			_, m, l = start(g)
			check(m, l, "seen_file")
		})
	}
}
