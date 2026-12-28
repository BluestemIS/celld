package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllowFrom(t *testing.T) {
	for _, c := range []struct {
		name       string
		allow      []string
		from, path string
		want       int
	}{
		{"nobody named", nil, "192.0.2.9:4000", "/api/snapshot", 200},
		{"the proxy", []string{"192.0.2.1"}, "192.0.2.1:4000", "/api/snapshot", 200},
		{"the proxy, mapped", []string{"192.0.2.1"}, "[::ffff:192.0.2.1]:4000", "/api/snapshot", 200},
		{"a network", []string{"192.0.2.0/28"}, "192.0.2.14:4000", "/api/incidents", 200},
		{"somebody else", []string{"192.0.2.1"}, "192.0.2.9:4000", "/api/snapshot", 403},
		{"somebody else, page", []string{"192.0.2.1"}, "192.0.2.9:4000", "/", 403},
		{"health", []string{"192.0.2.1"}, "192.0.2.9:4000", "/healthz", 200},
		{"path tricks", []string{"192.0.2.1"}, "192.0.2.9:4000", "/healthz/../api/snapshot", 403},
		{"unreadable entry", []string{"proxy"}, "192.0.2.9:4000", "/api/snapshot", 403},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, c.path, nil)
			r.RemoteAddr = c.from
			r.Header.Set("X-Forwarded-For", "192.0.2.1") // says nothing
			w := httptest.NewRecorder()
			New(Config{AllowFrom: c.allow}).Handler().ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("got %d, want %d", w.Code, c.want)
			}
		})
	}
}
