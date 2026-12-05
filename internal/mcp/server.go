//go:build !js && !wasm

// Package mcp implements WireVCR's native JSON-RPC 2.0 stdio MCP server so AI
// coding agents (Claude Code, Codex, Antigravity, Cursor) can discover local
// sessions, inspect Tokenflation waste, run Needleman-Wunsch diffs, verify
// mcp.lock + DLP policies, and simulate CoW VFS tool trajectories.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/diff"
	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// ServeStdio reads NDJSON JSON-RPC 2.0 requests from in and writes responses to out.
func ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp := HandleMessage([]byte(line))
		if len(resp) > 0 {
			_, _ = out.Write(append(resp, '\n'))
		}
	}
	return sc.Err()
}

// HandleMessage processes one JSON-RPC 2.0 request and returns serialized response JSON.
func HandleMessage(raw []byte) []byte {
	var req rpcReq
	if err := json.Unmarshal(raw, &req); err != nil {
		return encodeRPCError(json.RawMessage("null"), -32700, "parse error: "+err.Error())
	}

	if strings.HasPrefix(req.Method, "notifications/") && len(req.ID) == 0 {
		return nil
	}

	switch req.Method {
	case "initialize":
		return encodeRPCResult(req.ID, map[string]any{
			"protocolVersion": "2025-11-25",
			"serverInfo": map[string]any{
				"name":    "wirevcr",
				"version": "0.1.0",
			},
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
		})
	case "ping":
		return encodeRPCResult(req.ID, map[string]any{})
	case "tools/list":
		return encodeRPCResult(req.ID, map[string]any{"tools": toolCatalog()})
	case "tools/call":
		return handleToolCall(req.ID, req.Params)
	default:
		return encodeRPCError(req.ID, -32601, "method not found: "+req.Method)
	}
}

func handleToolCall(id json.RawMessage, paramsJSON []byte) []byte {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(paramsJSON, &p); err != nil {
		return encodeRPCError(id, -32602, "invalid params: "+err.Error())
	}

	var resObj any
	var err error
	switch p.Name {
	case "wirevcr_discover_sessions":
		resObj, err = importer.DiscoverLocalSessions()
	case "wirevcr_inspect_cassette":
		resObj, err = runInspectTool(p.Arguments)
	case "wirevcr_diff_cassettes":
		resObj, err = runDiffTool(p.Arguments)
	case "wirevcr_verify_security":
		resObj, err = runSecurityTool(p.Arguments)
	case "wirevcr_replay_vfs":
		resObj, err = runReplayTool(p.Arguments)
	default:
		return encodeRPCError(id, -32602, "unknown tool: "+p.Name)
	}

	if err != nil {
		return encodeToolTextResult(id, err.Error(), true)
	}
	b, _ := json.MarshalIndent(resObj, "", "  ")
	return encodeToolTextResult(id, string(b), false)
}

func runInspectTool(args map[string]any) (*types.AuditBundle, error) {
	c, err := loadCassetteFromArgs(args, "path", "content", "hint")
	if err != nil {
		return nil, err
	}
	fr := friction.Analyze(c)
	sec := security.InspectCassette(c, types.DefaultPolicy(), nil)
	return &types.AuditBundle{Cassette: c, Friction: fr, Security: sec}, nil
}

func runDiffTool(args map[string]any) (*types.TrajectoryDiff, error) {
	a, err := loadCassetteFromArgs(args, "base_path", "base_content", "base_hint")
	if err != nil {
		return nil, err
	}
	b, err := loadCassetteFromArgs(args, "pr_path", "pr_content", "pr_hint")
	if err != nil {
		return nil, err
	}
	return diff.Compute(a, b, types.DiffOptions{})
}

func runSecurityTool(args map[string]any) (*types.SecurityReport, error) {
	c, err := loadCassetteFromArgs(args, "path", "content", "hint")
	if err != nil {
		return nil, err
	}
	var lock *types.MCPLockFile
	if lp, _ := args["mcp_lock_path"].(string); lp != "" {
		if lb, rerr := os.ReadFile(lp); rerr == nil {
			lock, _ = security.ReadMCPLock(lb)
		}
	}
	return security.InspectCassette(c, types.DefaultPolicy(), lock), nil
}

func runReplayTool(args map[string]any) (*types.ReplayReport, error) {
	c, err := loadCassetteFromArgs(args, "path", "content", "hint")
	if err != nil {
		return nil, err
	}
	callsJSON, _ := args["calls_json"].(string)
	var calls []types.ToolCall
	if callsJSON != "" {
		if err := json.Unmarshal([]byte(callsJSON), &calls); err != nil {
			return nil, fmt.Errorf("invalid calls_json: %w", err)
		}
	} else {
		for _, t := range c.Turns {
			calls = append(calls, t.ToolCalls...)
		}
	}
	eng := vfs.NewReplayEngine(c, 0.5)
	return eng.ReplayTrajectory(calls), nil
}

func loadCassetteFromArgs(args map[string]any, pathKey, contentKey, hintKey string) (*types.Cassette, error) {
	hint, _ := args[hintKey].(string)
	if content, _ := args[contentKey].(string); content != "" {
		return importer.AutoDetectAndImport([]byte(content), hint)
	}
	path, _ := args[pathKey].(string)
	if path == "" {
		return nil, fmt.Errorf("missing %s or %s", pathKey, contentKey)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if hint == "" {
		hint = path
	}
	return importer.AutoDetectAndImport(raw, hint)
}

func toolCatalog() []map[string]any {
	return []map[string]any{
		{
			"name":        "wirevcr_discover_sessions",
			"description": "Discover local Claude Code, Codex, Gemini CLI, OpenCode, and Antigravity sessions.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "wirevcr_inspect_cassette",
			"description": "Audit a .vcr cassette or native transcript for Tokenflation waste, cache-busts, and security risks.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Local file path to cassette or session log"},
					"content": map[string]any{"type": "string", "description": "Optional inline JSON/JSONL content"},
				},
			},
		},
		{
			"name":        "wirevcr_diff_cassettes",
			"description": "Run Needleman-Wunsch structural trajectory alignment between two agent runs.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"base_path":    map[string]any{"type": "string"},
					"pr_path":      map[string]any{"type": "string"},
					"base_content": map[string]any{"type": "string"},
					"pr_content":   map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "wirevcr_verify_security",
			"description": "Inspect cassette against DLP secrets, CUA window rules, IFC taint, and optional mcp.lock pins.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":          map[string]any{"type": "string"},
					"content":       map[string]any{"type": "string"},
					"mcp_lock_path": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "wirevcr_replay_vfs",
			"description": "Execute safe 4-rung Plane-B CoW VFS sandbox replay over captured workspace snapshots.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"content":    map[string]any{"type": "string"},
					"calls_json": map[string]any{"type": "string"},
				},
			},
		},
	}
}

func encodeRPCResult(id json.RawMessage, result any) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"result":  result,
	})
	return b
}

func encodeToolTextResult(id json.RawMessage, text string, isErr bool) []byte {
	return encodeRPCResult(id, map[string]any{
		"isError": isErr,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	})
}

func encodeRPCError(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error":   map[string]any{"code": code, "message": msg},
	})
	return b
}
