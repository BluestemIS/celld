package dashboard

import (
	"slices"
	"testing"
)

func TestTopologyFromEnvironment(t *testing.T) {
	t.Setenv("RHIZODASH_BROKERS", "rhizod-node1, rhizod-node2,,")
	t.Setenv("RHIZODASH_HYPERVISORS", "hv1")
	var c Config
	c.ApplyEnv()
	c.ApplyDefaults()
	if !slices.Equal(c.Brokers, []string{"rhizod-node1", "rhizod-node2"}) || !slices.Equal(c.Hypervisors, []string{"hv1"}) {
		t.Fatalf("%+v", c)
	}
	if c.PrometheusURL+c.QdrantURL+c.OpikUIURL+c.GrafanaURL != "" {
		t.Fatalf("a service that nobody configured has a URL: %+v", c)
	}
	if e := NewCollector(c).Snapshot().Expected; len(e.Brokers) != 2 || len(e.Hypervisors) != 1 {
		t.Fatalf("%+v", e)
	}
}
