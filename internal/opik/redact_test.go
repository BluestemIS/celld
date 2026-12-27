package opik

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNoSecretInTraces(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	deep := map[string]any{"a": []any{map[string]any{"detail": "password=s3cr3t99"}}, "api_key": "s3cr3t99"}
	c.CreateTrace(context.Background(), Trace{Name: "t", Input: deep, Tags: []string{"token=s3cr3t99"}})
	c.CreateSpan(context.Background(), Span{Name: "s", Output: deep, Metadata: deep, Usage: map[string]int{"total_tokens": 12}})
	if len(got) != 2 || strings.Contains(strings.Join(got, ""), "s3cr3t99") || !strings.Contains(got[1], `"total_tokens":12`) {
		t.Fatalf("sent: %s", got)
	}
}
