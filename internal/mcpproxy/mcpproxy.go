//go:build !js && !wasm

// Package mcpproxy implements WireVCR's bidirectional MCP wire proxy over both
// stdio NDJSON and Streamable HTTP/SSE (2025-11-25 & 2026-07-28), enforcing
// mcp.lock pins, SQL/Shell/DLP/CUA capability policies, response size clamping,
// and offline deterministic cassette mock replay.
package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

// Config controls stdio / HTTP MCP wrapping, enforcement, and mock replay.
type Config struct {
	ServerName       string
	Command          string
	Args             []string
	Env              []string
	Policy           types.PolicyConfig
	Lock             *types.MCPLockFile
	Strict           bool
	MaxResponseBytes int
	SpillDir         string
	ReplayCassette   *types.Cassette
	UpstreamHTTPURL  string
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// Inspector enforces inline capability policy and records MCP wire events.
type Inspector struct {
	cfg           Config
	mu            sync.Mutex
	events        []types.MCPEvent
	findings      []types.SecurityFinding
	slowDripBytes int
	taintElevated bool
	pendingReq    map[string]pendingCall
	replayTools   map[string][]types.ToolResult
}

type pendingCall struct {
	method   string
	toolName string
}

// NewInspector initializes a thread-safe MCP wire policy enforcer & recorder.
func NewInspector(cfg Config) *Inspector {
	if cfg.ServerName == "" {
		cfg.ServerName = "mcp"
	}
	if cfg.Policy.DefaultHostMode == "" {
		cfg.Policy = types.DefaultPolicy()
	}
	if cfg.MaxResponseBytes <= 0 {
		if cfg.Policy.MaxResponseBytes > 0 {
			cfg.MaxResponseBytes = cfg.Policy.MaxResponseBytes
		} else {
			cfg.MaxResponseBytes = 16 * 1024
		}
	}
	ins := &Inspector{
		cfg:         cfg,
		pendingReq:  make(map[string]pendingCall),
		replayTools: make(map[string][]types.ToolResult),
	}
	if cfg.ReplayCassette != nil {
		for _, t := range cfg.ReplayCassette.Turns {
			resMap := make(map[string]types.ToolResult)
			for _, tr := range t.ToolResults {
				resMap[tr.CallID] = tr
			}
			for _, tc := range t.ToolCalls {
				if r, ok := resMap[tc.CallID]; ok {
					ins.replayTools[tc.Name] = append(ins.replayTools[tc.Name], r)
				}
			}
		}
	}
	return ins
}

// Events returns all captured MCPEvent records safely.
func (in *Inspector) Events() []types.MCPEvent {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := make([]types.MCPEvent, len(in.events))
	copy(out, in.events)
	return out
}

// Findings returns all inline policy/security violations flagged so far.
func (in *Inspector) Findings() []types.SecurityFinding {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := make([]types.SecurityFinding, len(in.findings))
	copy(out, in.findings)
	return out
}

// InspectClientMessage evaluates a JSON-RPC frame sent from client -> server.
// If policy blocks the call (or mock replay answers it), syntheticResp is non-nil
// and forward=false so the real child server never sees or executes it.
func (in *Inspector) InspectClientMessage(raw []byte, transport, sessionID, protoVer string) (forward bool, outRaw []byte, syntheticResp []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil, nil
	}
	var env rpcEnvelope
	if json.Unmarshal(trimmed, &env) != nil {
		return true, trimmed, nil
	}

	idStr := normalizeRPCID(env.ID)
	ev := types.MCPEvent{
		Direction:    "client->server",
		Transport:    transport,
		ProtocolVer:  protoVer,
		Method:       env.Method,
		JSONRPCID:    idStr,
		SessionID:    sessionID,
		ServerName:   in.cfg.ServerName,
		TimestampMs:  time.Now().UTC().UnixMilli(),
		Payload:      string(trimmed),
		PayloadBytes: len(trimmed),
	}

	var pMap map[string]any
	_ = json.Unmarshal(env.Params, &pMap)
	toolName, _ := pMap["name"].(string)
	if idStr != "" && env.Method != "" {
		in.mu.Lock()
		in.pendingReq[idStr] = pendingCall{method: env.Method, toolName: toolName}
		in.mu.Unlock()
	}

	if in.cfg.Strict && env.Method == "tools/call" {
		if reason := in.checkToolCallPolicy(toolName, env.Params); reason != "" {
			ev.SecurityFlags = append(ev.SecurityFlags, "blocked:"+reason)
			in.appendEvent(ev)
			return false, nil, buildJSONRPCError(env.ID, -32003, "wirevcr policy blocked: "+reason)
		}
	}

	if in.cfg.ReplayCassette != nil && env.Method == "tools/call" {
		if mock := in.mockToolCallResponse(env.ID, toolName); mock != nil {
			in.appendEvent(ev)
			return false, nil, mock
		}
	}

	in.appendEvent(ev)
	return true, trimmed, nil
}

// InspectServerMessage validates server -> client frames against mcp.lock,
// poisoning detectors, slow-drip tasks/update accumulators, DLP leaks, and size limits.
func (in *Inspector) InspectServerMessage(raw []byte, transport, sessionID, protoVer string) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var env rpcEnvelope
	if json.Unmarshal(trimmed, &env) != nil {
		return trimmed
	}

	idStr := normalizeRPCID(env.ID)
	method := env.Method
	var toolName string
	if method == "" && idStr != "" {
		in.mu.Lock()
		if pending, ok := in.pendingReq[idStr]; ok {
			method = pending.method
			toolName = pending.toolName
			delete(in.pendingReq, idStr)
		}
		in.mu.Unlock()
	}

	ev := types.MCPEvent{
		Direction:    "server->client",
		Transport:    transport,
		ProtocolVer:  protoVer,
		Method:       method,
		JSONRPCID:    idStr,
		SessionID:    sessionID,
		ServerName:   in.cfg.ServerName,
		TimestampMs:  time.Now().UTC().UnixMilli(),
		Payload:      string(trimmed),
		PayloadBytes: len(trimmed),
	}

	// Slow-drip tasks/update tracking (pipelock#590).
	if strings.Contains(strings.ToLower(method), "tasks/update") {
		in.mu.Lock()
		in.slowDripBytes += len(trimmed)
		totalDrip := in.slowDripBytes
		in.mu.Unlock()
		limit := in.cfg.Policy.SlowDripLimitB
		if limit <= 0 {
			limit = 4096
		}
		if totalDrip > limit && in.cfg.Strict {
			in.recordFinding(types.SecurityFinding{
				RuleID:   "mcp_slow_drip_limit",
				Category: "slow_drip_exfil",
				Severity: "high",
				Action:   "block",
				Host:     in.cfg.ServerName,
				Snippet:  fmt.Sprintf("cumulative tasks/update bytes=%d exceeded limit=%d", totalDrip, limit),
				Blocked:  true,
			})
			ev.SecurityFlags = append(ev.SecurityFlags, "slow_drip_blocked")
			in.appendEvent(ev)
			return buildJSONRPCError(env.ID, -32003, "wirevcr slow-drip tasks/update budget exceeded")
		}
	}

	// Rug-pull + poisoning inspection on tools/list or single server event.
	findings, drift, _ := security.VerifyMCPLock([]types.MCPEvent{ev}, in.cfg.Lock)
	if len(findings) > 0 || len(drift) > 0 {
		for _, f := range findings {
			in.recordFinding(f)
			ev.SecurityFlags = append(ev.SecurityFlags, f.RuleID)
		}
		if in.cfg.Strict && (len(drift) > 0 || hasCriticalFinding(findings)) {
			in.appendEvent(ev)
			return buildJSONRPCError(env.ID, -32004, "wirevcr mcp.lock / tool poisoning policy violation")
		}
	}

	// Scrub leaked secrets in responses & clamp oversized tool payloads.
	outStr := string(trimmed)
	redacted, dets := security.RedactText(outStr)
	if len(dets) > 0 {
		outStr = redacted
		ev.SecurityFlags = append(ev.SecurityFlags, "response_secret_redacted")
		in.mu.Lock()
		in.taintElevated = true
		in.mu.Unlock()
	}

	if in.cfg.MaxResponseBytes > 0 && len(outStr) > in.cfg.MaxResponseBytes && method == "tools/call" && env.ID != nil {
		if clamped := clampToolResultJSON(env.ID, toolName, outStr, in.cfg.MaxResponseBytes, in.cfg.SpillDir); clamped != nil {
			outStr = string(clamped)
			ev.SecurityFlags = append(ev.SecurityFlags, "clamped_oversized")
		}
	}

	in.appendEvent(ev)
	return []byte(outStr)
}

func (in *Inspector) checkToolCallPolicy(toolName string, paramsJSON []byte) string {
	var pMap map[string]any
	_ = json.Unmarshal(paramsJSON, &pMap)
	argsRaw := "{}"
	if args, ok := pMap["arguments"]; ok {
		b, _ := json.Marshal(args)
		argsRaw = string(b)
	}
	tc := types.ToolCall{
		Name:    toolName,
		RawArgs: argsRaw,
	}
	cass := &types.Cassette{
		ID: "live-check",
		Turns: []types.Turn{
			{Index: 0, ToolCalls: []types.ToolCall{tc}},
		},
	}
	rep := security.InspectCassette(cass, in.cfg.Policy, in.cfg.Lock)
	for _, f := range rep.Findings {
		if f.Category == "taint_exfil" && f.Action == "allow" {
			in.mu.Lock()
			in.taintElevated = true
			in.mu.Unlock()
			continue
		}
		if f.Blocked {
			in.recordFinding(f)
			return f.RuleID + ": " + f.Snippet
		}
	}
	in.mu.Lock()
	tainted := in.taintElevated
	in.mu.Unlock()
	if tainted && in.cfg.Policy.BlockOnTaintExfil && (strings.Contains(strings.ToLower(argsRaw), "https://") || strings.Contains(strings.ToLower(toolName), "http") || strings.Contains(strings.ToLower(toolName), "slack")) {
		return "ifc_tainted_egress after sensitive read"
	}
	return ""
}

func (in *Inspector) mockToolCallResponse(id json.RawMessage, toolName string) []byte {
	in.mu.Lock()
	defer in.mu.Unlock()
	q := in.replayTools[toolName]
	if len(q) == 0 {
		return nil
	}
	tr := q[0]
	in.replayTools[toolName] = q[1:]
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"result": map[string]any{
			"isError": tr.IsError,
			"content": []map[string]any{
				{"type": "text", "text": tr.RawOutput},
			},
			"_wirevcrReplayed": true,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func (in *Inspector) appendEvent(ev types.MCPEvent) {
	in.mu.Lock()
	defer in.mu.Unlock()
	ev.Seq = len(in.events) + 1
	in.events = append(in.events, ev)
}

func (in *Inspector) recordFinding(f types.SecurityFinding) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.findings = append(in.findings, f)
}

// WrapStdio spawns cfg.Command and bridges clientIn/clientOut <-> child stdin/stdout
// cleanly line-by-line while piping stderr untouched to errOut.
func WrapStdio(ctx context.Context, clientIn io.Reader, clientOut, errOut io.Writer, cfg Config) (*Inspector, error) {
	ins := NewInspector(cfg)
	if cfg.ReplayCassette != nil && cfg.Command == "" {
		// Pure offline mock stdio replay with no child process spawned.
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			_, _, syn := ins.InspectClientMessage(sc.Bytes(), "stdio", "", "")
			if syn != nil {
				_, _ = fmt.Fprintf(clientOut, "%s\n", syn)
			} else {
				var env rpcEnvelope
				_ = json.Unmarshal(sc.Bytes(), &env)
				_, _ = fmt.Fprintf(clientOut, "%s\n", buildJSONRPCError(env.ID, -32601, "no mock entry in cassette"))
			}
		}
		return ins, nil
	}

	cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...)
	if len(cfg.Env) > 0 {
		cmd.Env = cfg.Env
	}
	cmd.Stderr = errOut
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var outMu sync.Mutex
	var closed bool
	writeClient := func(line []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		if closed {
			return
		}
		pkt := append(append([]byte(nil), line...), '\n')
		_, _ = clientOut.Write(pkt)
	}

	var outWg sync.WaitGroup
	inDone := make(chan struct{})
	go func() {
		defer close(inDone)
		defer childIn.Close()
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			fwd, clean, syn := ins.InspectClientMessage(sc.Bytes(), "stdio", "", "")
			if syn != nil {
				writeClient(syn)
				continue
			}
			if fwd {
				pkt := append(append([]byte(nil), clean...), '\n')
				_, _ = childIn.Write(pkt)
			}
		}
	}()
	outWg.Add(1)
	go func() {
		defer outWg.Done()
		sc := bufio.NewScanner(childOut)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			out := ins.InspectServerMessage(sc.Bytes(), "stdio", "", "")
			if len(out) > 0 {
				writeClient(out)
			}
		}
	}()

	// Drain childOut completely before cmd.Wait() closes the OS stdout pipe.
	outWg.Wait()
	waitErr := cmd.Wait()
	select {
	case <-inDone:
	case <-time.After(50 * time.Millisecond):
	}
	outMu.Lock()
	closed = true
	outMu.Unlock()
	return ins, waitErr
}

// HTTPHandler serves Streamable HTTP MCP proxy handling 2025-11-25 (Mcp-Session-Id)
// and 2026-07-28 (Mcp-Method / Mcp-Name) headers cleanly.
func (in *Inspector) HTTPHandler() http.Handler {
	client := &http.Client{Timeout: 60 * time.Second}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.Header.Get("Mcp-Session-Id")
		protoVer := r.Header.Get("Mcp-Protocol-Version")
		if protoVer == "" {
			protoVer = "2026-07-28"
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		fwd, clean, syn := in.InspectClientMessage(body, "streamable_http", sessionID, protoVer)
		if syn != nil {
			w.Header().Set("Content-Type", "application/json")
			if sessionID != "" {
				w.Header().Set("Mcp-Session-Id", sessionID)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(syn)
			return
		}
		if !fwd || in.cfg.UpstreamHTTPURL == "" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, in.cfg.UpstreamHTTPURL, bytes.NewReader(clean))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for k, vals := range r.Header {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		inspected := in.InspectServerMessage(respBody, "streamable_http", sessionID, protoVer)
		for k, vals := range resp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(inspected)
	})
}

func clampToolResultJSON(id json.RawMessage, toolName, raw string, maxBytes int, spillDir string) []byte {
	summary := raw
	if len(summary) > maxBytes/2 {
		summary = summary[:maxBytes/2]
	}
	spillNote := ""
	if spillDir != "" {
		_, sum := cassette.CanonicalizeJSON(raw)
		spillPath := filepath.Join(spillDir, fmt.Sprintf("mcp-spill-%s.json", sum[:12]))
		spillNote = fmt.Sprintf(" (full payload %d bytes truncated cleanly; target=%s)", len(raw), spillPath)
	} else {
		spillNote = fmt.Sprintf(" (clamped from %d bytes to protect agent context)", len(raw))
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"result": map[string]any{
			"content": []map[string]any{
				{
					"type": "text",
					"text": fmt.Sprintf("[WireVCR Clamped Output: tool=%s%s]\n%s", toolName, spillNote, summary),
				},
			},
			"_wirevcrClamped": true,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func buildJSONRPCError(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func normalizeRPCID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	return s
}

func hasCriticalFinding(in []types.SecurityFinding) bool {
	for _, f := range in {
		if f.Severity == "critical" || f.Category == "rug_pull" {
			return true
		}
	}
	return false
}
