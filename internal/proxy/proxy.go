//go:build !js && !wasm

// Package proxy implements WireVCR's local HTTP/HTTPS CONNECT MITM & reverse
// wire proxy with NO_PROXY fidelity, 401/Set-Cookie preservation, out-of-band
// secret cloaking, response leak scrubbing, SSE turn capture, and mock replay.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/platform"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

// Config configures the live wire tap / replay proxy server.
type Config struct {
	ListenAddr     string
	LocalCA        *platform.LocalCA
	Policy         types.PolicyConfig
	Secrets        map[string]string
	UpstreamMap    map[string]string // optional path/provider target overrides for reverse proxy mode
	ReplayCassette *types.Cassette   // non-nil enables offline deterministic LLM/HTTP mock replay
	StrictDLP      bool              // block requests attempting cloaked secret exfil to unapproved hosts
	IgnoreHosts    []string
	Harness        string
	Workspace      string
	GitCommit      string
}

// Server captures live LLM & HTTP wire traffic into a thread-safe Cassette.
type Server struct {
	cfg        Config
	ln         net.Listener
	httpSrv    *http.Server
	client     *http.Client
	vault      *security.CloakVault
	noProxyFn  func(string) bool
	ignoreMap  map[string]bool
	mu         sync.Mutex
	cass       *types.Cassette
	replayIdx  int
	closedOnce sync.Once
}

// Start binds an HTTP/CONNECT proxy server cleanly and starts serving in a goroutine.
func Start(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Policy.DefaultHostMode == "" {
		cfg.Policy = types.DefaultPolicy()
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy listen %s: %w", cfg.ListenAddr, err)
	}

	ignoreMap := make(map[string]bool)
	for _, h := range append(cfg.Policy.IgnoreHosts, cfg.IgnoreHosts...) {
		if n := normalizeHostPort(h); n != "" {
			ignoreMap[n] = true
		}
	}

	harness := cfg.Harness
	if harness == "" {
		harness = "proxy"
	}

	s := &Server{
		cfg:       cfg,
		ln:        ln,
		client:    newPassthroughClient(),
		vault:     security.NewCloakVault(cfg.Secrets, cfg.Policy),
		noProxyFn: platform.ParseNoProxy(""),
		ignoreMap: ignoreMap,
		cass: &types.Cassette{
			Version:   types.CassetteVersion,
			ID:        fmt.Sprintf("vcr-proxy-%d", time.Now().UTC().Unix()),
			CreatedAt: time.Now().UTC(),
			Harness:   harness,
			Workspace: cfg.Workspace,
			GitCommit: cfg.GitCommit,
		},
	}

	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s, nil
}

// Addr returns the bound loopback address ("127.0.0.1:port").
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// URL returns the base HTTP URL for the running proxy.
func (s *Server) URL() string {
	return "http://" + s.Addr()
}

// Shutdown stops accepting connections and waits briefly for active handlers.
func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	s.closedOnce.Do(func() {
		err = s.httpSrv.Shutdown(ctx)
	})
	return err
}

// SnapshotCassette returns a finalized deep-copy of the captured cassette so far.
func (s *Server) SnapshotCassette() *types.Cassette {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := *s.cass
	out.Turns = append([]types.Turn(nil), s.cass.Turns...)
	out.MCPEvents = append([]types.MCPEvent(nil), s.cass.MCPEvents...)
	cassette.FinalizeSummary(&out)
	return &out
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}

	targetURL, host := s.resolveTargetURL(r)
	if targetURL == nil {
		http.Error(w, "wirevcr proxy: unable to resolve upstream URL", http.StatusBadRequest)
		return
	}

	// Preserve ignore-hosts and NO_PROXY passthrough semantics cleanly.
	if s.shouldBypass(host) {
		s.forwardRawBypass(w, r, targetURL)
		return
	}

	s.handleHTTPExchange(w, r, targetURL, host)
}

func (s *Server) handleHTTPExchange(w http.ResponseWriter, r *http.Request, targetURL *url.URL, host string) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, 32*1024*1024))
	if err != nil {
		http.Error(w, "wirevcr proxy: read request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Clone and inspect headers + body for cloaked placeholder tokens.
	outHeader := cloneHeader(r.Header)
	deleteProxyHopHeaders(outHeader)

	bodyText, bodyCloaked, bodyBlocked, bodyReason := s.vault.InjectForHost(host, string(reqBody))
	if bodyBlocked {
		s.writeBlockedJSON(w, host, bodyReason)
		return
	}

	for hk, vals := range outHeader {
		for idx, hv := range vals {
			newVal, _, hBlocked, hReason := s.vault.InjectForHost(host, hv)
			if hBlocked {
				s.writeBlockedJSON(w, host, hReason)
				return
			}
			outHeader[hk][idx] = newVal
		}
	}

	if bodyCloaked > 0 {
		reqBody = []byte(bodyText)
	}

	// Offline Mock Replay mode avoids network hits completely.
	if s.cfg.ReplayCassette != nil {
		s.serveMockReplay(w, r, targetURL, reqBody)
		return
	}

	start := time.Now()
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "wirevcr proxy: invalid upstream request: "+err.Error(), http.StatusBadGateway)
		return
	}
	upReq.Header = outHeader
	upReq.ContentLength = int64(len(reqBody))
	if host != "" {
		upReq.Host = host
	}

	resp, err := s.client.Do(upReq)
	if err != nil {
		http.Error(w, "wirevcr proxy: upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy headers verbatim (explicitly preserving multi-value Set-Cookie & status codes like 401).
	copyHeadersVerbatim(w.Header(), resp.Header)
	w.Header().Del("Content-Length") // body may be scrubbed; let Go frame accurately without truncation bugs

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	var capturedResp bytes.Buffer
	var ttfbMs int64

	w.WriteHeader(resp.StatusCode)
	flusher, canFlush := w.(http.Flusher)

	if isSSE {
		buf := make([]byte, 8192)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if ttfbMs == 0 {
					ttfbMs = time.Since(start).Milliseconds()
				}
				chunk := buf[:n]
				cleanStr, _ := s.vault.ScrubResponse(host, string(chunk))
				cleanBytes := []byte(cleanStr)
				capturedResp.Write(cleanBytes)
				_, _ = w.Write(cleanBytes)
				if canFlush {
					flusher.Flush()
				}
			}
			if rerr != nil {
				break
			}
		}
	} else {
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		ttfbMs = time.Since(start).Milliseconds()
		cleanStr, _ := s.vault.ScrubResponse(host, string(rawResp))
		cleanBytes := []byte(cleanStr)
		capturedResp.Write(cleanBytes)
		_, _ = w.Write(cleanBytes)
	}

	totalMs := time.Since(start).Milliseconds()
	s.recordTurn(targetURL, reqBody, capturedResp.Bytes(), resp.StatusCode, totalMs, ttfbMs)
}

func (s *Server) serveMockReplay(w http.ResponseWriter, r *http.Request, targetURL *url.URL, reqBody []byte) {
	s.mu.Lock()
	var turn types.Turn
	hasTurn := len(s.cass.Turns) > 0
	if !hasTurn && s.cfg.ReplayCassette != nil && len(s.cfg.ReplayCassette.Turns) > 0 {
		idx := s.replayIdx
		if idx >= len(s.cfg.ReplayCassette.Turns) {
			idx = len(s.cfg.ReplayCassette.Turns) - 1
		}
		turn = s.cfg.ReplayCassette.Turns[idx]
		s.replayIdx++
		hasTurn = true
	} else if s.cfg.ReplayCassette != nil && s.replayIdx < len(s.cfg.ReplayCassette.Turns) {
		turn = s.cfg.ReplayCassette.Turns[s.replayIdx]
		s.replayIdx++
		hasTurn = true
	}
	s.mu.Unlock()

	if !hasTurn {
		http.Error(w, "wirevcr mock replay: cassette has no turns", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-WireVCR-Replay", "true")
	w.WriteHeader(http.StatusOK)

	path := targetURL.Path
	var payload map[string]any
	switch {
	case strings.Contains(path, "/v1/messages") || turn.Provider == "anthropic":
		content := []map[string]any{{"type": "text", "text": turn.TextPreview}}
		for _, tc := range turn.ToolCalls {
			var inp any
			_ = json.Unmarshal([]byte(tc.RawArgs), &inp)
			content = append(content, map[string]any{
				"type":  "tool_use",
				"id":    tc.CallID,
				"name":  tc.Name,
				"input": inp,
			})
		}
		payload = map[string]any{
			"id":      turn.ID,
			"type":    "message",
			"role":    "assistant",
			"model":   turn.Model,
			"content": content,
			"usage": map[string]any{
				"input_tokens":                turn.Usage.InputTokens,
				"output_tokens":               turn.Usage.OutputTokens,
				"cache_read_input_tokens":     turn.Usage.CacheReadTokens,
				"cache_creation_input_tokens": turn.Usage.CacheCreationTokens,
			},
		}
	default:
		msg := map[string]any{"role": "assistant", "content": turn.TextPreview}
		var calls []map[string]any
		for _, tc := range turn.ToolCalls {
			calls = append(calls, map[string]any{
				"id":   tc.CallID,
				"type": "function",
				"function": map[string]any{
					"name":      tc.Name,
					"arguments": tc.RawArgs,
				},
			})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		payload = map[string]any{
			"id":    turn.ID,
			"model": turn.Model,
			"choices": []map[string]any{
				{"index": 0, "message": msg, "finish_reason": "stop"},
			},
			"usage": map[string]any{
				"prompt_tokens":     turn.Usage.InputTokens,
				"completion_tokens": turn.Usage.OutputTokens,
			},
		}
	}
	b, _ := json.Marshal(payload)
	_, _ = w.Write(b)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	hostPort := r.Host
	if hostPort == "" {
		hostPort = r.URL.Host
	}
	host := normalizeHostPort(hostPort)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "wirevcr proxy: hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	if s.shouldBypass(host) || s.cfg.LocalCA == nil {
		// Direct tunnel passthrough without MITM when NO_PROXY, ignore-hosts, or no CA.
		targetAddr := hostPort
		if !strings.Contains(targetAddr, ":") {
			targetAddr += ":443"
		}
		upConn, derr := net.DialTimeout("tcp", targetAddr, 10*time.Second)
		if derr != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			_ = clientConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer upConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(upConn, clientConn)
		}()
		go func() {
			defer upConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, upConn)
		}()
		return
	}

	leafCert, err := s.cfg.LocalCA.LeafCertForHost(host)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		_ = clientConn.Close()
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}

	go s.serveMITMConn(tlsConn, hostPort)
}

func (s *Server) serveMITMConn(conn net.Conn, authority string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		if req.URL.Host == "" {
			if req.Host != "" {
				req.URL.Host = req.Host
			} else {
				req.URL.Host = authority
			}
		}
		rec := newConnResponseWriter(conn, req.ProtoMajor, req.ProtoMinor)
		s.handleHTTPExchange(rec, req, req.URL, normalizeHostPort(req.URL.Host))
		rec.finish()
		if req.Close {
			return
		}
	}
}

func (s *Server) recordTurn(targetURL *url.URL, reqBody, respBody []byte, statusCode int, latencyMs, ttfbMs int64) {
	path := targetURL.Path
	var parsed *types.Turn
	var err error

	switch {
	case strings.Contains(path, "/v1/messages"):
		parsed, err = importer.ParseAnthropicSSE(respBody, statusCode, latencyMs, targetURL.String())
	case strings.Contains(path, "/v1/responses"):
		parsed, err = importer.ParseOpenAIResponsesSSE(respBody, statusCode, latencyMs, targetURL.String())
	case strings.Contains(path, "/v1/chat/completions"):
		parsed, err = importer.ParseOpenAIChatSSE(respBody, statusCode, latencyMs, targetURL.String())
	case strings.Contains(path, "/interactions"):
		parsed, err = importer.ParseGeminiInteractions(respBody, statusCode, latencyMs, targetURL.String())
	case strings.Contains(path, "generateContent") || strings.Contains(path, "streamGenerateContent"):
		parsed, err = importer.ParseGeminiStream(respBody, statusCode, latencyMs, targetURL.String())
	}

	if err != nil || parsed == nil {
		return
	}
	parsed.TTFBMs = ttfbMs
	populateRequestHashes(parsed, reqBody)

	s.mu.Lock()
	defer s.mu.Unlock()
	parsed.Index = len(s.cass.Turns)
	if s.cass.Model == "" && parsed.Model != "" {
		s.cass.Model = parsed.Model
	}
	if s.cass.Provider == "" && parsed.Provider != "" {
		s.cass.Provider = parsed.Provider
	}
	s.cass.Turns = append(s.cass.Turns, *parsed)
}

func populateRequestHashes(turn *types.Turn, reqBody []byte) {
	if len(reqBody) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(reqBody, &m) != nil {
		_, h := cassette.CanonicalizeJSON(string(reqBody))
		turn.RequestHash = h
		return
	}
	_, turn.RequestHash = cassette.CanonicalizeJSON(string(reqBody))
	if sys, ok := m["system"]; ok {
		b, _ := json.Marshal(sys)
		_, turn.SystemHash = cassette.CanonicalizeJSON(string(b))
	} else if sys2, ok := m["system_instruction"]; ok {
		b, _ := json.Marshal(sys2)
		_, turn.SystemHash = cassette.CanonicalizeJSON(string(b))
	}
	if tools, ok := m["tools"]; ok {
		b, _ := json.Marshal(tools)
		raw := string(b)
		_, turn.SchemaHash = cassette.CanonicalizeJSON(raw)
		turn.SchemaTokens = len(raw) / 4
	}
	if msgs, ok := m["messages"].([]any); ok && len(msgs) > 0 {
		prefixEnd := len(msgs) - 1
		if prefixEnd < 1 {
			prefixEnd = 1
		}
		b, _ := json.Marshal(msgs[:prefixEnd])
		_, turn.PrefixHash = cassette.CanonicalizeJSON(string(b))
	}
}

func (s *Server) resolveTargetURL(r *http.Request) (*url.URL, string) {
	if r.URL.IsAbs() {
		return r.URL, normalizeHostPort(r.URL.Host)
	}
	p := r.URL.Path
	for prefix, base := range s.cfg.UpstreamMap {
		if strings.HasPrefix(p, prefix) {
			u, err := url.Parse(strings.TrimRight(base, "/") + r.URL.RequestURI())
			if err == nil {
				return u, normalizeHostPort(u.Host)
			}
		}
	}
	// Default provider path routing when reverse-proxied without absolute URL.
	var defaultBase string
	switch {
	case strings.HasPrefix(p, "/v1/messages"):
		defaultBase = "https://api.anthropic.com"
	case strings.HasPrefix(p, "/v1/responses") || strings.HasPrefix(p, "/v1/chat/completions"):
		defaultBase = "https://api.openai.com"
	case strings.HasPrefix(p, "/v1beta/"):
		defaultBase = "https://generativelanguage.googleapis.com"
	default:
		if r.Host != "" && !strings.EqualFold(r.Host, s.Addr()) {
			defaultBase = "https://" + r.Host
		}
	}
	if defaultBase == "" {
		return nil, ""
	}
	u, err := url.Parse(defaultBase + r.URL.RequestURI())
	if err != nil {
		return nil, ""
	}
	return u, normalizeHostPort(u.Host)
}

func (s *Server) shouldBypass(host string) bool {
	if host == "" {
		return false
	}
	if s.ignoreMap[host] {
		return true
	}
	return s.noProxyFn != nil && s.noProxyFn(host)
}

func (s *Server) forwardRawBypass(w http.ResponseWriter, r *http.Request, targetURL *url.URL) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	req.Header = cloneHeader(r.Header)
	resp, err := s.client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeadersVerbatim(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) writeBlockedJSON(w http.ResponseWriter, host, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":    "wirevcr_policy_blocked",
			"host":    host,
			"message": reason,
		},
	})
	_, _ = w.Write(b)
}

func newPassthroughClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Minute,
		Transport: &http.Transport{
			Proxy: nil, // prevent proxy recursion loop!
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return platform.FallbackDialContext(ctx, dialer, network, addr)
			},
			ForceAttemptHTTP2: false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

func copyHeadersVerbatim(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func deleteProxyHopHeaders(h http.Header) {
	for _, k := range []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Connection"} {
		h.Del(k)
	}
}

func normalizeHostPort(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Host
		}
	}
	h, _, err := net.SplitHostPort(s)
	if err == nil {
		return h
	}
	return s
}

// connResponseWriter adapts raw hijacked TLS sockets for ServeHTTP reuse.
type connResponseWriter struct {
	conn        net.Conn
	hdr         http.Header
	wroteHeader bool
	chunked     bool
	protoMajor  int
	protoMinor  int
}

func newConnResponseWriter(c net.Conn, major, minor int) *connResponseWriter {
	if major == 0 {
		major = 1
		minor = 1
	}
	return &connResponseWriter{conn: c, hdr: make(http.Header), protoMajor: major, protoMinor: minor}
}

func (w *connResponseWriter) Header() http.Header { return w.hdr }

func (w *connResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.chunked = w.protoMajor == 1 && w.protoMinor == 1 && w.hdr.Get("Content-Length") == ""
	if w.chunked {
		w.hdr.Set("Transfer-Encoding", "chunked")
	}
	statusText := http.StatusText(code)
	if statusText == "" {
		statusText = "Status"
	}
	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/%d.%d %d %s\r\n", w.protoMajor, w.protoMinor, code, statusText)
	_ = w.hdr.Write(&head)
	head.WriteString("\r\n")
	_, _ = w.conn.Write(head.Bytes())
}

func (w *connResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !w.chunked {
		return w.conn.Write(p)
	}
	hdr := fmt.Sprintf("%x\r\n", len(p))
	if _, err := io.WriteString(w.conn, hdr); err != nil {
		return 0, err
	}
	n, err := w.conn.Write(p)
	if err != nil {
		return n, err
	}
	_, err = io.WriteString(w.conn, "\r\n")
	return n, err
}

func (w *connResponseWriter) Flush() {}

func (w *connResponseWriter) finish() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.chunked {
		_, _ = io.WriteString(w.conn, "0\r\n\r\n")
	}
}

var _ = errors.New
