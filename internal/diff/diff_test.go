package diff

import (
	"testing"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestComputeNeedlemanWunschDivergenceAndGate(t *testing.T) {
	base := &types.Cassette{
		Version: types.CassetteVersion,
		ID:      "base-run",
		Turns: []types.Turn{
			{
				Index:      0,
				SystemHash: "s1",
				PrefixHash: "p1",
				Usage:      types.TokenUsage{InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 800, EstimatedCostUSD: 0.01},
				ToolCalls: []types.ToolCall{
					{CallID: "1", Kind: "fs_read", Name: "Read", TargetPath: "a.go", RawArgs: `{"path":"a.go"}`, CanonicalArgsHash: "ha"},
					{CallID: "2", Kind: "shell", Name: "Bash", Command: "go test ./...", RawArgs: `{"command":"go test ./..."}`, CanonicalArgsHash: "ht"},
				},
			},
		},
	}

	pr := &types.Cassette{
		Version: types.CassetteVersion,
		ID:      "pr-run",
		Turns: []types.Turn{
			{
				Index:      0,
				SystemHash: "s1",
				PrefixHash: "p1",
				Usage:      types.TokenUsage{InputTokens: 2000, OutputTokens: 200, CacheReadTokens: 800, EstimatedCostUSD: 0.02},
				ToolCalls: []types.ToolCall{
					{CallID: "1", Kind: "fs_read", Name: "Read", TargetPath: "a.go", RawArgs: `{"path":"a.go"}`, CanonicalArgsHash: "ha"},
					// Inserted 2-step grep loop
					{CallID: "x1", Kind: "fs_search", Name: "Grep", QueryPattern: "secret", RawArgs: `{"pattern":"secret"}`, CanonicalArgsHash: "hg1"},
					{CallID: "x2", Kind: "fs_search", Name: "Grep", QueryPattern: "token", RawArgs: `{"pattern":"token"}`, CanonicalArgsHash: "hg2"},
					{CallID: "2", Kind: "shell", Name: "Bash", Command: "go test -v ./...", RawArgs: `{"command":"go test -v ./..."}`, CanonicalArgsHash: "ht2"},
				},
			},
		},
	}

	d, err := Compute(base, pr, types.DiffOptions{
		MaxTokenDeltaPct: 20,
		FailOnDivergence: true,
	})
	if err != nil {
		t.Fatalf("Compute failed: %v", err)
	}
	if d.MatchCount < 1 || d.FirstDivergenceIdx != 1 {
		t.Fatalf("expected match followed by divergence at idx 1, got match=%d div=%d steps=%+v", d.MatchCount, d.FirstDivergenceIdx, d.AlignedSteps)
	}
	if d.InsertedLoopCount < 1 || d.TokenDelta != 1100 {
		t.Fatalf("unexpected delta/insert counts: %+v", d)
	}
	if d.GatePassed || len(d.GateViolations) == 0 {
		t.Fatalf("expected CI gate to fail on token spike and divergence, got %+v", d)
	}
}
