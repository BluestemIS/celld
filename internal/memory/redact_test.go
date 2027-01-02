package memory

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BluestemIS/rhizod/internal/authority"
)

// The text goes to two places: the model that makes the vector, and the store.
func TestNoSecretInMemory(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.URL.Path+" "+string(b))
		_, _ = io.WriteString(w, `{"data":[{"embedding":[0.125,1e-7]}],"result":[]}`)
	}))
	defer srv.Close()
	c := New(Config{Enabled: true, Gate: authority.New("serve", authority.Enforce), QdrantURL: srv.URL, EmbedURL: srv.URL + "/embed"})
	if err := c.Store(context.Background(), Antibody{Unit: "db.service", ErrorSig: "DB_PASSWORD=s3cr3t99", FixSummary: "set token: s3cr3t99"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Recall(context.Background(), "db.service password=s3cr3t99"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got, "\n")
	if len(got) != 11 || strings.Contains(all, "s3cr3t99") || strings.Count(all, "[REDACTED:SECRET]") < 5 {
		t.Fatalf("sent %d:\n%s", len(got), all)
	}
}
