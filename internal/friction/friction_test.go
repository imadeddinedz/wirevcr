package friction

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestAnalyzeFrictionSixBucketsAndAssert(t *testing.T) {
	bigOut := strings.Repeat("A", 20*1024)
	c := &types.Cassette{
		Version: types.CassetteVersion,
		ID:      "fr-test-01",
		Harness: "claude",
		Model:   "claude-sonnet-4-6",
		Turns: []types.Turn{
			{
				Index:        0,
				Timestamp:    time.Now().UTC(),
				SystemHash:   "sys1",
				SchemaHash:   "sch1",
				PrefixHash:   "pfx1",
				SchemaTokens: 600,
				Usage:        types.TokenUsage{InputTokens: 1200, OutputTokens: 150, CacheReadTokens: 1000},
				ToolCalls: []types.ToolCall{
					{CallID: "c1", Seq: 0, Kind: "fs_read", Name: "Read", TargetPath: "src/app.go", RawArgs: `{"path":"src/app.go"}`, SchemaTokens: 600},
					{CallID: "c2", Seq: 1, Kind: "fs_search", Name: "Grep", QueryPattern: "authToken", TargetPath: "src/", RawArgs: `{"pattern":"authToken"}`},
				},
				ToolResults: []types.ToolResult{
					{CallID: "c1", Seq: 0, RawOutput: bigOut, OutputBytes: len(bigOut)},
					{CallID: "c2", Seq: 1, RawOutput: "", OutputBytes: 0},
				},
			},
			{
				Index:        1,
				SystemHash:   "sys2", // triggers cache bust
				SchemaHash:   "sch1",
				PrefixHash:   "pfx2",
				SchemaTokens: 600,
				Usage:        types.TokenUsage{InputTokens: 1400, OutputTokens: 200, CacheReadTokens: 100},
				ToolCalls: []types.ToolCall{
					{CallID: "c3", Seq: 0, Kind: "fs_read", Name: "Read", TargetPath: "src/app.go", RawArgs: `{"path":"src/app.go"}`}, // duplicate read!
					{CallID: "c4", Seq: 1, Kind: "fs_search", Name: "Grep", QueryPattern: "authToken", TargetPath: "src/", RawArgs: `{"pattern":"authToken"}`},
					{CallID: "c5", Seq: 2, Kind: "fs_search", Name: "Grep", QueryPattern: "authToken", TargetPath: "src", RawArgs: `{"pattern":"authToken"}`},
					{CallID: "c6", Seq: 3, Kind: "shell", Name: "Bash", Command: "go test ./...", RawArgs: `{"command":"go test ./..."}`},
					{CallID: "c7", Seq: 4, Kind: "shell", Name: "Bash", Command: "go test ./...", RawArgs: `{"command":"go test ./..."}`},
				},
				ToolResults: []types.ToolResult{
					{CallID: "c3", Seq: 0, RawOutput: bigOut, OutputBytes: len(bigOut)},
					{CallID: "c4", Seq: 1, RawOutput: "", OutputBytes: 0},
					{CallID: "c5", Seq: 2, RawOutput: "", OutputBytes: 0},
					{CallID: "c6", Seq: 3, IsError: true, ExitCode: 1, RawOutput: "FAIL"},
					{CallID: "c7", Seq: 4, IsError: true, ExitCode: 1, RawOutput: "FAIL"},
				},
			},
		},
	}

	rep := Analyze(c)
	if rep.DuplicateReadTokens == 0 || rep.GrepThrashTokens == 0 || rep.OversizedBloatTokens == 0 || rep.FailedLoopTokens == 0 || rep.CacheBustPenaltyTokens == 0 || rep.SchemaTaxTokens == 0 {
		t.Fatalf("expected all 6 waste buckets populated, got: %+v", rep)
	}
	if rep.WastedTokensTotal <= 0 || rep.Score >= 100 {
		t.Fatalf("expected degraded efficiency score, got score=%d waste=%d", rep.Score, rep.WastedTokensTotal)
	}

	res := Assert(c, nil, types.AssertConfig{MaxDuplicateReads: 0, MaxGrepThrash: 0})
	if res.Passed || res.ExitCode != types.ExitGateFailed {
		t.Fatalf("expected ExitGateFailed, got %+v", res)
	}

	ledgerPath := filepath.Join(t.TempDir(), "gain.jsonl")
	if err := AppendGain(ledgerPath, c, rep, nil); err != nil {
		t.Fatalf("AppendGain: %v", err)
	}
	ledger, err := LoadLedger(ledgerPath)
	if err != nil || ledger.SessionsAudited != 1 {
		t.Fatalf("LoadLedger: err=%v ledger=%+v", err, ledger)
	}
}
