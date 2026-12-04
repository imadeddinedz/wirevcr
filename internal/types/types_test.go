package types

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCassetteJSONRoundtrip(t *testing.T) {
	c := Cassette{
		Version:   CassetteVersion,
		ID:        "cass-test-001",
		CreatedAt: time.Date(2026, 12, 4, 23, 0, 0, 0, time.UTC),
		Harness:   "claude",
		Model:     "claude-sonnet-4-6",
		Turns: []Turn{
			{
				Index:       0,
				Provider:    "anthropic",
				CacheStatus: "hit",
				Usage:       TokenUsage{InputTokens: 1200, OutputTokens: 150, CacheReadTokens: 900},
				ToolCalls: []ToolCall{
					{CallID: "c1", Seq: 0, Kind: "fs_read", Name: "Read", TargetPath: "src/app.go"},
				},
				ToolResults: []ToolResult{
					{CallID: "c1", Seq: 0, OutputBytes: 128, ReplayRung: RungCoWVFS},
				},
			},
		},
		Summary: CassetteSummary{TurnCount: 1, ToolCallCount: 1, InputTokens: 1200, OutputTokens: 150},
	}

	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var got Cassette
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if got.ID != c.ID || got.Turns[0].ToolResults[0].ReplayRung != RungCoWVFS {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
}

func TestReplayRungString(t *testing.T) {
	if RungCoWVFS.String() != "cow_vfs" || RungSandboxBlocked.String() != "sandbox_blocked" {
		t.Fatalf("unexpected rung strings")
	}
}
