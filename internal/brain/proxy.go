package brain

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BluestemIS/rhizod/internal/redact"
)

const (
	maxProxyCalls = 200     // model calls in one session
	maxProxyBody  = 8 << 20 // bytes in one request
)

// proxy stands between a Pi session and its model. It holds the key of the provider, which the session and the
// commands it starts never see, and filters every request: a session also sends what its commands have printed.
//
// The session gets a token that works only here, only for its own model and only until the session ends.
type proxy struct {
	URL, Token string
	srv        *http.Server
}

func startProxy(ctx context.Context, upstream, key, model string, red *redact.Scrubber) (*proxy, error) {
	var rnd [24]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("model proxy: %w", err)
	}
	p := &proxy{URL: "http://" + ln.Addr().String() + "/v1", Token: hex.EncodeToString(rnd[:])}
	target := strings.TrimRight(upstream, "/") + "/chat/completions"
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var calls atomic.Int64

	fail := func(w http.ResponseWriter, code int, why string) {
		log.Printf("rhizod brain: model proxy refused a request: %s", why)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "rhizod: " + why, "code": code}})
	}
	p.srv = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+p.Token)) != 1 {
				fail(w, http.StatusUnauthorized, "wrong token")
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
				fail(w, http.StatusNotFound, "only chat completions are allowed")
				return
			}
			if calls.Add(1) > maxProxyCalls {
				// Not 429: Pi would try again.
				fail(w, http.StatusForbidden, "too many requests in one session")
				return
			}
			var body map[string]any
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProxyBody))
			dec.UseNumber()
			if err := dec.Decode(&body); err != nil {
				fail(w, http.StatusBadRequest, "request is not JSON or too long")
				return
			}
			if body["model"] != model {
				fail(w, http.StatusForbidden, "only the model of this session is allowed")
				return
			}
			for _, k := range []string{"models", "route", "plugins"} { // other models and web access at OpenRouter
				delete(body, k)
			}
			clean, err := red.Request("llm", body)
			if err != nil {
				fail(w, http.StatusForbidden, err.Error())
				return
			}
			req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target, strings.NewReader(string(clean)))
			if err != nil {
				fail(w, http.StatusBadGateway, "bad address of the model")
				return
			}
			req.Header.Set("Content-Type", "application/json")
			if a := r.Header.Get("Accept"); a != "" {
				req.Header.Set("Accept", a)
			}
			if key != "" {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			resp, err := client.Do(req)
			if err != nil {
				fail(w, http.StatusBadGateway, "model not reachable")
				return
			}
			defer resp.Body.Close()
			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(flusher{w}, resp.Body) // a stream has to arrive as it comes
		}),
	}
	go func() {
		if err := p.srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("rhizod brain: model proxy: %v", err)
		}
	}()
	return p, nil
}

// Close ends the proxy and every request under way.
func (p *proxy) Close() { _ = p.srv.Close() }

type flusher struct{ w http.ResponseWriter }

func (f flusher) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}
