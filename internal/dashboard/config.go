package dashboard

import (
	"os"
	"strings"

	"github.com/BluestemIS/rhizod/internal/nervous"
)

// Config configures the strictly read-only rhizodash web dashboard server.
type Config struct {
	ListenAddr       string         `yaml:"listen_addr"`
	NATS             nervous.Config `yaml:"nats"`
	PrometheusURL    string         `yaml:"prometheus_url"`
	QdrantURL        string         `yaml:"qdrant_url"`
	QdrantKeyFile    string         `yaml:"qdrant_key_file"` // a key that may only read is enough
	QdrantKey        string         `yaml:"-"`               // the key itself, only from the environment of a container
	QdrantCollection string         `yaml:"qdrant_collection"`
	OpikUIURL        string         `yaml:"opik_ui_url"`
	GrafanaURL       string         `yaml:"grafana_url"`
	// Brokers (server names, such as rhizod-node1) and Hypervisors stay in the topology while they are away.
	Brokers     []string `yaml:"brokers"`
	Hypervisors []string `yaml:"hypervisors"`
	Version     string   `yaml:"version"`
	Commit      string   `yaml:"commit"`
	// AllowFrom are the addresses and networks that may ask for more than /healthz, for example those of the proxy
	// that decides who may look. Empty: everybody.
	AllowFrom []string `yaml:"allow_from"`
}

// ApplyEnv overrides Config fields from RHIZODASH_* environment variables when set.
func (c *Config) ApplyEnv() {
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_LISTEN")); v != "" {
		c.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_NATS_URL")); v != "" {
		c.NATS.URL = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_NATS_CERT")); v != "" {
		c.NATS.CertFile = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_NATS_KEY")); v != "" {
		c.NATS.KeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_NATS_CA")); v != "" {
		c.NATS.CAFile = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_PROM_URL")); v != "" {
		c.PrometheusURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_QDRANT_URL")); v != "" {
		c.QdrantURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_QDRANT_KEY_FILE")); v != "" {
		c.QdrantKeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_QDRANT_KEY")); v != "" {
		c.QdrantKey = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_QDRANT_COLLECTION")); v != "" {
		c.QdrantCollection = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_OPIK_UI_URL")); v != "" {
		c.OpikUIURL = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_GRAFANA_URL")); v != "" {
		c.GrafanaURL = v
	}
	if v := splitList(os.Getenv("RHIZODASH_BROKERS")); len(v) > 0 {
		c.Brokers = v
	}
	if v := splitList(os.Getenv("RHIZODASH_HYPERVISORS")); len(v) > 0 {
		c.Hypervisors = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_VERSION")); v != "" {
		c.Version = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_COMMIT")); v != "" {
		c.Commit = v
	}
	if v := strings.TrimSpace(os.Getenv("RHIZODASH_ALLOW_FROM")); v != "" {
		c.AllowFrom = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ApplyDefaults populates safe defaults for any unset fields. A service without a URL is not used.
func (c *Config) ApplyDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = ":8090"
	}
	if c.NATS.Name == "" {
		c.NATS.Name = "rhizodash"
	}
	c.PrometheusURL = strings.TrimRight(c.PrometheusURL, "/")
	c.QdrantURL = strings.TrimRight(c.QdrantURL, "/")
	if c.QdrantCollection == "" {
		c.QdrantCollection = "rhizod_antibodies"
	}
	c.OpikUIURL = strings.TrimRight(c.OpikUIURL, "/")
	if c.Version == "" {
		c.Version = "dev"
	}
}
