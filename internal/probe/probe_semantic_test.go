package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeHTTPExpect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		case "/slow":
			time.Sleep(80 * time.Millisecond)
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"degraded"}`))
		}
	}))
	defer srv.Close()

	if code, err := ProbeHTTPExpect(context.Background(), srv.URL+"/ok", time.Second, `"healthy"`, 500); err != nil || code != 200 {
		t.Fatalf("expected healthy pass, got code=%d err=%v", code, err)
	}
	if _, err := ProbeHTTPExpect(context.Background(), srv.URL+"/bad", time.Second, `"healthy"`, 0); err == nil {
		t.Fatal("expected body mismatch error")
	}
	if _, err := ProbeHTTPExpect(context.Background(), srv.URL+"/slow", time.Second, "", 20); err == nil {
		t.Fatal("expected latency ceiling error")
	}
}
