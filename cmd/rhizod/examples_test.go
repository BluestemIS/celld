package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/BluestemIS/rhizod/internal/acl"
	"github.com/BluestemIS/rhizod/internal/ambassador"
	"github.com/BluestemIS/rhizod/internal/dashboard"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/node"
	"github.com/BluestemIS/rhizod/internal/perimeter"
	"github.com/BluestemIS/rhizod/internal/warden"
	"gopkg.in/yaml.v3"
)

// The examples have only settings that exist.
func TestExamples(t *testing.T) {
	dir := filepath.Join("..", "..", "examples")
	known := map[string]any{"rhizod.yaml": &node.Config{}, "execd.yaml": &executor.Config{}, "ai.yaml": &aiConfig{}, "warden.yaml": &warden.Config{},
		"steward.yaml": &gitops.StewardConfig{}, "reviewer.yaml": &reviewerConfig{}, "ambassador.yaml": &ambassador.Config{},
		"perimeter.yaml": &perimeter.Config{}, "dashboard.yaml": &dashboard.Config{}, "client.yaml": &clientConfig{},
		"trusted_keys.yaml": &struct {
			Hosts []gitops.TrustedHost `yaml:"hosts"`
		}{}}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		name := filepath.Base(f)
		if name == "identities.yaml" {
			c, err := acl.Load(f)
			if err == nil {
				_, err = c.Render()
			}
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		into, ok := known[name]
		if !ok {
			t.Errorf("%s: nobody reads this example", name)
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var all map[string]any
		if err := yaml.Unmarshal(data, &all); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		delete(all, "authority") // read by loadYAML
		data, _ = yaml.Marshal(all)
		d := yaml.NewDecoder(bytes.NewReader(data))
		d.KnownFields(true)
		if err := d.Decode(into); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if c, ok := into.(*executor.Config); ok {
			if _, err := executor.NewServer(*c, executor.Deps{}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if len(files) != len(known)+1 {
		t.Errorf("%d examples, %d known", len(files), len(known)+1)
	}
}
