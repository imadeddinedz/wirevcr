//go:build !js && !wasm

// Package server runs WireVCR's loopback HTTP web inspector (`wirevcr serve`),
// enforcing Host-header DNS-rebinding protection and serving the embedded SPA.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/diff"
	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/report"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
	"github.com/imadeddinedz/wirevcr/ui"
)

// Config configures the local web UI server.
type Config struct {
	Addr      string
	Cassettes []*types.Cassette
	Diff      *types.TrajectoryDiff
}

// Server holds loaded bundles and serves JSON APIs + the offline SPA.
type Server struct {
	cfg     Config
	httpSrv *http.Server
	ln      net.Listener
	mu      sync.RWMutex
	bundles []*types.AuditBundle
	diffRes *types.TrajectoryDiff
}

// New constructs and validates a loopback-only WireVCR web server.
func New(cfg Config) (*Server, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8090"
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err == nil && host != "" && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, errors.New("server: loopback binding required (127.0.0.1 or localhost)")
	}
	s := &Server{cfg: cfg, diffRes: cfg.Diff}
	for _, c := range cfg.Cassettes {
		if c == nil {
			continue
		}
		cassette.FinalizeSummary(c)
		fr := friction.Analyze(c)
		sec := security.InspectCassette(c, types.DefaultPolicy(), nil)
		s.bundles = append(s.bundles, &types.AuditBundle{Cassette: c, Friction: fr, Security: sec})
	}
	if s.diffRes == nil && len(s.bundles) >= 2 {
		if d, err := diff.Compute(s.bundles[0].Cassette, s.bundles[1].Cassette, types.DiffOptions{}); err == nil {
			s.diffRes = d
		}
	}
	return s, nil
}

// Start binds the TCP listener and begins serving in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.httpSrv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() string {
	if s.ln == nil {
		return s.cfg.Addr
	}
	return s.ln.Addr().String()
}

// Shutdown cleanly closes the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

// Handler builds the DNS-rebinding-protected HTTP router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	subFS, err := fs.Sub(ui.DistFS, "dist")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(subFS)))
	}

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "wirevcr"})
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"bundles": s.bundles,
			"diff":    s.diffRes,
		})
	})
	mux.HandleFunc("/api/discover", func(w http.ResponseWriter, r *http.Request) {
		sessions, _ := importer.DiscoverLocalSessions()
		writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
	})
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Content string `json:"content"`
			Hint    string `json:"hint"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if json.Unmarshal(raw, &req) != nil || req.Content == "" {
			http.Error(w, "invalid content payload", http.StatusBadRequest)
			return
		}
		c, err := importer.AutoDetectAndImport([]byte(req.Content), req.Hint)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fr := friction.Analyze(c)
		sec := security.InspectCassette(c, types.DefaultPolicy(), nil)
		bundle := &types.AuditBundle{Cassette: c, Friction: fr, Security: sec}
		s.mu.Lock()
		s.bundles = append([]*types.AuditBundle{bundle}, s.bundles...)
		if len(s.bundles) >= 2 {
			if d, derr := diff.Compute(s.bundles[1].Cassette, s.bundles[0].Cassette, types.DiffOptions{}); derr == nil {
				s.diffRes = d
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, bundle)
	})
	mux.HandleFunc("/api/replay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			CassetteID string           `json:"cassetteId"`
			Calls      []types.ToolCall `json:"calls"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		if json.Unmarshal(raw, &req) != nil {
			http.Error(w, "invalid replay body", http.StatusBadRequest)
			return
		}
		s.mu.RLock()
		var target *types.Cassette
		for _, b := range s.bundles {
			if req.CassetteID == "" || b.Cassette.ID == req.CassetteID {
				target = b.Cassette
				break
			}
		}
		s.mu.RUnlock()
		if target == nil {
			http.Error(w, "cassette not found", http.StatusNotFound)
			return
		}
		eng := vfs.NewReplayEngine(target, 0.5)
		writeJSON(w, http.StatusOK, eng.ReplayTrajectory(req.Calls))
	})
	mux.HandleFunc("/api/svg", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if len(s.bundles) == 0 {
			http.Error(w, "no bundle loaded", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = io.WriteString(w, report.RenderFrictionSVG(s.bundles[0]))
	})

	return dnsRebindGuard(mux)
}

func dnsRebindGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "" && host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
