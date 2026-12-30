// Package controltest gives tests a pause switch with keys of its own.
package controltest

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/BluestemIS/rhizod/internal/control"
	"gopkg.in/yaml.v3"
)

type Switch struct {
	Dir                 string
	StopKey, ReleaseKey ed25519.PrivateKey
	n                   atomic.Int32
}

// New makes the keys directly. The passphrase of a real key file would cost every test a second.
func New(t testing.TB) *Switch {
	t.Helper()
	s := &Switch{Dir: t.TempDir()}
	pub := map[string][]string{}
	for name, key := range map[string]*ed25519.PrivateKey{"stop": &s.StopKey, "release": &s.ReleaseKey} {
		p, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		*key, pub[name] = k, []string{base64.StdEncoding.EncodeToString(p)}
	}
	data, _ := yaml.Marshal(pub)
	if err := os.WriteFile(filepath.Join(s.Dir, "control_keys.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// Host gives the settings of one more host, with a memory of its own.
func (s *Switch) Host() control.Config {
	return control.Config{KeysFile: filepath.Join(s.Dir, "control_keys.yaml"), SeenFile: filepath.Join(s.Dir, fmt.Sprintf("seen-%d.json", s.n.Add(1)))}
}

func (s *Switch) memory() (*control.Memory, error) {
	return control.NewMemory(control.Config{KeysFile: filepath.Join(s.Dir, "control_keys.yaml"), SeenFile: filepath.Join(s.Dir, "operator.json")})
}

// Init sets up the records and leaves the mesh paused.
func (s *Switch) Init(st control.Store) error {
	m, err := s.memory()
	if err == nil {
		_, err = control.Init(st, m, s.ReleaseKey, 0, "test")
	}
	return err
}

// Start sets up the records and lets the mesh run.
func (s *Switch) Start(t testing.TB, st control.Store) {
	t.Helper()
	if err := s.Init(st); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(st, control.All); err != nil {
		t.Fatal(err)
	}
}

func (s *Switch) Pause(st control.Store, scope string) error {
	m, err := control.LoadKeys(filepath.Join(s.Dir, "control_keys.yaml"))
	if err == nil {
		_, err = control.Pause(st, m, s.StopKey, scope, "test pause", "test")
	}
	return err
}

func (s *Switch) Release(st control.Store, scope string) error {
	m, err := s.memory()
	if err != nil {
		return err
	}
	p, err := control.PlanRelease(st, m, scope, "test", "test")
	if err != nil {
		return err
	}
	return p.Commit(st, m, s.ReleaseKey)
}
