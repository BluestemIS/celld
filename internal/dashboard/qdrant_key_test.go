package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestQdrantKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"result":{"points":[]}}`))
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("k1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RHIZODASH_QDRANT_URL", srv.URL)
	for env, want := range map[string]bool{"": false, "RHIZODASH_QDRANT_KEY=k1": true, "RHIZODASH_QDRANT_KEY=k2": false, "RHIZODASH_QDRANT_KEY_FILE=" + file: true} {
		t.Setenv("RHIZODASH_QDRANT_KEY", "")
		t.Setenv("RHIZODASH_QDRANT_KEY_FILE", "")
		for i := range env {
			if env[i] == '=' {
				t.Setenv(env[:i], env[i+1:])
				break
			}
		}
		var cfg Config
		cfg.ApplyEnv()
		cfg.ApplyDefaults()
		c := NewCollector(cfg)
		c.pollQdrant(context.Background())
		if c.qdrantOK != want {
			t.Errorf("%q: %v", env, c.qdrantOK)
		}
	}
}
