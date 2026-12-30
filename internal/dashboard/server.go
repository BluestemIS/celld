package dashboard

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
)

//go:embed web/*
var embeddedWeb embed.FS

// Server serves the read-only rhizodash HTTP API, SSE stream, and embedded web assets.
type Server struct {
	cfg       Config
	collector *Collector
	webFS     fs.FS
}

// New constructs a Server and its underlying read-only Collector.
func New(cfg Config) *Server {
	cfg.ApplyDefaults()
	sub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		panic(fmt.Sprintf("embed web fs: %v", err))
	}
	return &Server{
		cfg:       cfg,
		collector: NewCollector(cfg),
		webFS:     sub,
	}
}

// Collector exposes the underlying collector (used by tests).
func (s *Server) Collector() *Collector { return s.collector }

// Handler returns the configured http.Handler with all dashboard routes mounted.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/snapshot", s.handleSnapshot)
	mux.HandleFunc("GET /api/incidents", s.handleIncidents)
	mux.HandleFunc("GET /api/incidents/{id}", s.handleIncidentDetail)
	mux.HandleFunc("GET /api/stream", s.handleStream)
	mux.HandleFunc("GET /web/", s.handleStatic)
	mux.HandleFunc("GET /", s.handleIndex)
	return securityHeaders(s.onlyFrom(mux))
}

// onlyFrom refuses callers outside AllowFrom. The health check stays open. It looks at the address of the connection and
// at no header, which everybody can write. An entry that cannot be read allows nobody.
func (s *Server) onlyFrom(next http.Handler) http.Handler {
	if len(s.cfg.AllowFrom) == 0 {
		return next
	}
	var nets []netip.Prefix
	for _, a := range s.cfg.AllowFrom {
		if ip, err := netip.ParseAddr(a); err == nil {
			nets = append(nets, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		} else if n, err := netip.ParsePrefix(a); err == nil {
			nets = append(nets, n.Masked())
		} else {
			log.Printf("rhizodash: allow_from: %q is no address and no network", a)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			from, err := netip.ParseAddrPort(r.RemoteAddr)
			if err != nil || !slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(from.Addr().Unmap()) }) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Run starts background collection and the HTTP server, stopping gracefully when ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	httpSrv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go s.collector.Run(ctx)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("rhizodash listening on %s (nats=%s prom=%s qdrant=%s)",
			s.cfg.ListenAddr, s.cfg.NATS.URL, s.cfg.PrometheusURL, s.cfg.QdrantURL)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	snap := s.collector.Snapshot()
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:        "ok",
		NATSConnected: snap.NATSConnected,
		QuorumOK:      snap.Quorum.OK,
		Posture:       snap.Posture,
		Nodes:         snap.Counts.TotalNodes,
	})
}

func (s *Server) handleSnapshot(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.collector.Snapshot())
}

func (s *Server) handleIncidents(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.collector.Incidents())
}

func (s *Server) handleIncidentDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing incident id", http.StatusBadRequest)
		return
	}
	detail, ok := s.collector.IncidentDetail(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := s.collector.Subscribe()
	defer s.collector.Unsubscribe(ch)

	// Send immediate initial snapshot so the UI hydrates without waiting for the next tick.
	if initData, err := json.Marshal(s.collector.Snapshot()); err == nil {
		fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", initData)
		flusher.Flush()
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.event, msg.data)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = w.Write([]byte(": keepalive\n\n"))
			flusher.Flush()
		}
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.serveAsset(w, r, "index.html")
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/web/")
	if name == "" || name == "." || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	s.serveAsset(w, r, name)
}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	data, err := fs.ReadFile(s.webFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ext := path.Ext(name)
	ctype := mime.TypeByExtension(ext)
	switch ext {
	case ".html":
		ctype = "text/html; charset=utf-8"
	case ".css":
		ctype = "text/css; charset=utf-8"
	case ".js":
		ctype = "application/javascript; charset=utf-8"
	case ".svg":
		ctype = "image/svg+xml"
	}
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
