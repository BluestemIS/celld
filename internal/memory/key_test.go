package memory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
)

// Qdrant gets the key, a new one without a restart, and the service that makes the embeddings never sees it.
func TestQdrantKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	want := "first"
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	qdrant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Header.Get("Authorization") != "Bearer "+want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"result":[]}`))
	}))
	defer qdrant.Close()
	embed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := r.Header.Get("Authorization"); h != "" {
			t.Errorf("the embeddings service got %q", h)
		}
		_, _ = w.Write([]byte(`{"data":[{"embedding":[0.1]}]}`))
	}))
	defer embed.Close()
	cfg := Config{Gate: authority.New("serve", authority.Enforce), Enabled: true, QdrantURL: qdrant.URL, EmbedURL: embed.URL, QdrantKeyFile: file}
	c := New(cfg)

	write("first\n")
	for range 2 {
		if _, err := c.Recall(context.Background(), "x"); err != nil {
			t.Fatal(err)
		}
		if err := c.Store(context.Background(), Antibody{Unit: "a.service", Outcome: "cured"}); err != nil {
			t.Fatal(err)
		}
		want = "second"
		write(want)
	}

	// Without a usable key nothing is sent.
	before := asked
	write(" \n")
	if _, err := c.Recall(context.Background(), "x"); err == nil {
		t.Error("an empty key is no error")
	}
	_ = os.Remove(file)
	if _, err := c.Recall(context.Background(), "x"); err == nil || asked != before {
		t.Error("asked without its key", err)
	}

	cfg.QdrantKeyFile = ""
	if _, err := New(cfg).Recall(context.Background(), "x"); err == nil {
		t.Error("the test server lets everybody in")
	}
}
