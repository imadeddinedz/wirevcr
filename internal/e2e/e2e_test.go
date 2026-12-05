//go:build !js && !wasm

// Package e2e exercises full cross-package WireVCR workflows end-to-end across
// loopback HTTP/SSE proxy capture, cloaked secret sandboxing, stdio MCP wiring,
// Needleman-Wunsch diffing, Plane-B CoW VFS replay, embedded SPA serving, and js/wasm compilation.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/diff"
	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/mcpproxy"
	"github.com/imadeddinedz/wirevcr/internal/proxy"
	"github.com/imadeddinedz/wirevcr/internal/sandbox"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/server"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
)

func TestFullWireToCassetteToCoWReplayAndServerFlow(t *testing.T) {
	// 1. Live mock Anthropic SSE server
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\n"+
			`data: {"type":"message_start","message":{"id":"m_e2e","model":"claude-sonnet-4-6","usage":{"input_tokens":800,"cache_read_input_tokens":400}}}`+"\n\n"+
			"event: content_block_start\n"+
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tc_1","name":"Read"}}`+"\n\n"+
			"event: content_block_delta\n"+
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"app.go\"}"}}`+"\n\n"+
			"event: message_delta\n"+
			`data: {"type":"message_delta","usage":{"output_tokens":60}}`+"\n\n")
	}))
	defer up.Close()

	work := t.TempDir()
	_ = os.WriteFile(filepath.Join(work, "app.go"), []byte("package main\nfunc Version() string { return \"v1\" }\n"), 0o644)

	prx, err := proxy.Start(proxy.Config{
		Policy:      types.DefaultPolicy(),
		UpstreamMap: map[string]string{"/v1/": up.URL},
		Workspace:   work,
	})
	if err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer func() { _ = prx.Shutdown(context.Background()) }()

	resp, err := http.Post(prx.URL()+"/v1/messages", "application/json", strings.NewReader(`{"model":"claude-sonnet-4-6","system":"You are clean","tools":[],"messages":[{"role":"user","content":"read"}]}`))
	if err != nil {
		t.Fatalf("POST proxy: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	cass := prx.SnapshotCassette()
	entries, blobs, _ := sandbox.CaptureWorkspaceSnapshot(work, 0, 0)
	cass.VFSSnapshot = entries
	cass.VFSBlobs = blobs
	cassette.FinalizeSummary(cass)

	if len(cass.Turns) != 1 || len(cass.Turns[0].ToolCalls) != 1 {
		t.Fatalf("expected recorded turn with 1 tool call: %+v", cass)
	}

	// 2. Execute Plane-B CoW VFS Replay over captured snapshot
	eng := vfs.NewReplayEngine(cass, 0.5)
	rep := eng.ReplayTrajectory([]types.ToolCall{
		{CallID: "1", Kind: "fs_read", Name: "Read", RawArgs: `{"path":"app.go"}`},
		{CallID: "2", Kind: "fs_write", Name: "Write", RawArgs: `{"path":"app.go","content":"package main\nfunc Version() string { return \"v2\" }\n"}`},
		{CallID: "3", Kind: "shell", Name: "Bash", Command: "rm -rf .", RawArgs: `{"command":"rm -rf ."}`},
	})
	if rep.ExactHits != 1 || rep.VFSHits != 1 || rep.BlockedCount != 1 {
		t.Fatalf("unexpected CoW replay outcomes: %+v", rep)
	}

	// 3. Needleman-Wunsch Diff between clean base and mutated cassette
	prCass := cassette.ExportSanitized(cass, nil)
	prCass.ID = "pr-cass"
	prCass.Turns[0].ToolCalls = append(prCass.Turns[0].ToolCalls,
		types.ToolCall{CallID: "2", Kind: "fs_search", Name: "Grep", QueryPattern: "x", RawArgs: `{"pattern":"x"}`},
		types.ToolCall{CallID: "3", Kind: "fs_search", Name: "Grep", QueryPattern: "y", RawArgs: `{"pattern":"y"}`},
	)
	d, err := diff.Compute(cass, prCass, types.DiffOptions{FailOnDivergence: true})
	if err != nil || d.GatePassed || d.InsertedLoopCount != 1 {
		t.Fatalf("expected diff divergence failure & inserted loop=1, got %+v err=%v", d, err)
	}

	// 4. Loopback HTTP Server serving /api/state cleanly
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", Cassettes: []*types.Cassette{cass, prCass}, Diff: d})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	sResp, err := http.Get("http://" + srv.Addr() + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	defer sResp.Body.Close()
	if sResp.StatusCode != 200 {
		t.Fatalf("expected 200 on /api/state, got %d", sResp.StatusCode)
	}
	_ = friction.Analyze(cass)
	_ = security.InspectCassette(cass, types.DefaultPolicy(), nil)
}

func TestLiveStdioMCPSubprocessWrapAndWASMBuild(t *testing.T) {
	// Test live MCP stdio child subprocess over mcpproxy.WrapStdio using `cat`-like shell JSON echo
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	script := `while IFS= read -r line; do case "$line" in *"tools/list"*) echo '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"ping","description":"ok","inputSchema":{"type":"object"}}]}}';; *) echo '{"jsonrpc":"2.0","id":2,"result":{"ok":true}}';; esac; done`
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"db_sql","arguments":{"sql":"DROP TABLE prod;"}}}` + "\n")

	var out, errBuf bytes.Buffer
	ins, err := mcpproxy.WrapStdio(ctx, in, &out, &errBuf, mcpproxy.Config{
		ServerName: "demo-sh",
		Command:    "sh",
		Args:       []string{"-c", script},
		Strict:     true,
		Policy:     types.DefaultPolicy(),
	})
	if err != nil {
		t.Fatalf("WrapStdio: %v stderr=%s", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "ping") || !strings.Contains(out.String(), "wirevcr policy blocked") {
		t.Fatalf("expected live tools/list pass + SQL DROP block, got:\n%s", out.String())
	}
	lock := security.GenerateMCPLock(ins.Events(), nil)
	if len(lock.Servers["demo-sh"].Tools) != 1 {
		t.Fatalf("expected pinned tool from live subprocess MCP: %+v", lock)
	}

	// Verify cmd/wirevcr-wasm builds cleanly to js/wasm in this E2E run
	wasmOut := filepath.Join(t.TempDir(), "test.wasm")
	buildCmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", wasmOut, "../../cmd/wirevcr-wasm")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=js", "GOARCH=wasm")
	if outBytes, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("cmd/wirevcr-wasm build failed: %v\n%s", err, outBytes)
	}
	info, err := os.Stat(wasmOut)
	if err != nil || info.Size() < 1000000 {
		t.Fatalf("unexpected wasm size: %v %v", info, err)
	}
	_ = json.Valid([]byte("{}"))
}
