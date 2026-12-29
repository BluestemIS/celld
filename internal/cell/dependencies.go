package cell

import (
	"fmt"
	"os"
	"slices"

	"gopkg.in/yaml.v3"
)

// DependencyEntry describes one upstream dependency and the hosts that rely on it.
type DependencyEntry struct {
	Upstream   string   `yaml:"upstream"`
	Owner      string   `yaml:"owner"`
	Kind       string   `yaml:"kind"`
	Dependents []string `yaml:"dependents,omitempty"`
	Brokers    []string `yaml:"brokers,omitempty"`
	MinOnline  int      `yaml:"min_online,omitempty"`
}

// DependencyInventory is the Git-managed fleet dependency map (P2 / T09).
type DependencyInventory struct {
	Version      int               `yaml:"version"`
	Dependencies []DependencyEntry `yaml:"dependencies"`
}

// LoadDependencyInventory reads and parses a YAML dependency inventory file.
func LoadDependencyInventory(path string) (*DependencyInventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var inv DependencyInventory
	if err := yaml.Unmarshal(raw, &inv); err != nil {
		return nil, fmt.Errorf("parse dependency inventory %s: %w", path, err)
	}
	if len(inv.Dependencies) == 0 {
		return nil, fmt.Errorf("dependency inventory %s has no entries", path)
	}
	return &inv, nil
}

// UpstreamsFor returns the sorted, deduplicated upstream names that host depends on.
// Self-owned upstreams are excluded so a host never inhibits itself.
func (inv *DependencyInventory) UpstreamsFor(host string) []string {
	if inv == nil || host == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, d := range inv.Dependencies {
		if d.Upstream == "" || d.Owner == host || seen[d.Upstream] {
			continue
		}
		if slices.Contains(d.Dependents, host) {
			seen[d.Upstream] = true
			out = append(out, d.Upstream)
		}
	}
	slices.Sort(out)
	return out
}

func (c *Cell) effectiveDepends(u UnitConfig) []string {
	if len(c.hostDeps) == 0 {
		return u.DependsOn
	}
	out := slices.Clone(u.DependsOn)
	for _, d := range c.hostDeps {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}
