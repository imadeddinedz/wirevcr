//go:build !js && !wasm

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPStdioInitializeListAndReplay(t *testing.T) {
	cassJSON := `{"version":"1.0","id":"mcp-test","harness":"claude","turns":[{"index":0,"provider":"anthropic","usage":{"inputTokens":400,"outputTokens":50},"toolCalls":[{"callId":"1","kind":"fs_read","name":"Read","targetPath":"a.go","rawArgs":"{\"path\":\"a.go\"}"}],"toolResults":[{"callId":"1","rawOutput":"pkg main"}]}],"vfsSnapshot":[{"path":"a.go","sha256":"b1","size":8}],"vfsBlobs":{"b1":"pkg main"}}`
	inLines := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wirevcr_replay_vfs","arguments":{"content":` + mustJSON(cassJSON) + `}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeStdio(context.Background(), strings.NewReader(inLines), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC replies, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], "wirevcr_diff_cassettes") || !strings.Contains(lines[2], "exactHits") {
		t.Fatalf("unexpected MCP replies:\n%s", out.String())
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
