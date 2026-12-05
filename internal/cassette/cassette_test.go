package cassette

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func sampleCassette() *types.Cassette {
	c := &types.Cassette{
		Version:   types.CassetteVersion,
		ID:        "cass-unit-01",
		CreatedAt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
		Harness:   "claude",
		Model:     "claude-sonnet-4-6",
		Workspace: "/tmp/proj",
		Turns: []types.Turn{
			{
				Index:     0,
				Provider:  "anthropic",
				LatencyMs: 420,
				Usage: types.TokenUsage{
					InputTokens:      1500,
					OutputTokens:     220,
					CacheReadTokens:  800,
					EstimatedCostUSD: 0.008,
				},
				ToolCalls: []types.ToolCall{
					{
						CallID:            "call_1",
						Seq:               0,
						Kind:              "fs_read",
						Name:              "Read",
						TargetPath:        "README.md",
						RawArgs:           `{"b":2,"a":1,"path":"README.md"}`,
						CanonicalArgsHash: "h1",
					},
				},
				ToolResults: []types.ToolResult{
					{
						CallID:       "call_1",
						Seq:          0,
						RawOutput:    "Bearer sk-proj-superSecretOpenAIKey1234567890abcd",
						OutputBytes:  49,
						OutputTokens: 12,
					},
				},
			},
		},
		MCPEvents: []types.MCPEvent{
			{
				Seq:       1,
				Direction: "client->server",
				Transport: "stdio",
				Method:    "tools/call",
				Payload:   `{"token":"ghp_1234567890abcdefghijklmnopqrstuv"}`,
			},
		},
		VFSSnapshot: []types.FileEntry{
			{Path: "README.md", SHA256: "deadbeef", Size: 11},
		},
		VFSBlobs: map[string]string{
			"deadbeef": "hello world",
		},
	}
	FinalizeSummary(c)
	return c
}

func TestJSONLAndSingleJSONRoundtrip(t *testing.T) {
	c := sampleCassette()

	var buf bytes.Buffer
	if err := WriteJSONL(&buf, c); err != nil {
		t.Fatalf("WriteJSONL: %v", err)
	}
	got, err := ParseJSONL(&buf)
	if err != nil {
		t.Fatalf("ParseJSONL: %v", err)
	}
	if got.ID != c.ID || len(got.Turns) != 1 || len(got.MCPEvents) != 1 || got.VFSBlobs["deadbeef"] != "hello world" {
		t.Fatalf("JSONL roundtrip mismatch: %+v", got)
	}
	if got.Summary.InputTokens != 1500 || got.Summary.ToolCallCount != 1 {
		t.Fatalf("summary mismatch: %+v", got.Summary)
	}

	raw, err := MarshalCassette(c)
	if err != nil {
		t.Fatalf("MarshalCassette: %v", err)
	}
	fromSingle, err := UnmarshalCassette(raw)
	if err != nil {
		t.Fatalf("UnmarshalCassette: %v", err)
	}
	if fromSingle.ID != c.ID || len(fromSingle.VFSSnapshot) != 1 {
		t.Fatalf("single JSON roundtrip mismatch")
	}
}

func TestCanonicalizeJSON(t *testing.T) {
	c1, h1 := CanonicalizeJSON(`{"z":1,"a":{"d":true,"b":2.0}}`)
	c2, h2 := CanonicalizeJSON(`{"a": {"b": 2, "d": true}, "z": 1}`)
	if c1 != c2 || h1 != h2 {
		t.Fatalf("canonical mismatch: (%s, %s) vs (%s, %s)", c1, h1, c2, h2)
	}
}

func TestExportSanitized(t *testing.T) {
	c := sampleCassette()
	clean := ExportSanitized(c, []string{"README.md-secret-custom"})
	if !clean.Sanitized {
		t.Fatalf("expected Sanitized=true")
	}
	if strings.Contains(clean.Turns[0].ToolResults[0].RawOutput, "superSecretOpenAIKey") {
		t.Fatalf("secret leaked in ToolResult: %s", clean.Turns[0].ToolResults[0].RawOutput)
	}
	if strings.Contains(clean.MCPEvents[0].Payload, "ghp_") {
		t.Fatalf("github pat leaked in MCPEvent: %s", clean.MCPEvents[0].Payload)
	}
	if !strings.Contains(c.Turns[0].ToolResults[0].RawOutput, "superSecretOpenAIKey") {
		t.Fatalf("original cassette was mutated")
	}
}
