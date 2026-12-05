//go:build !js && !wasm

package tui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestTUIStateTransitionsAndRunLoop(t *testing.T) {
	bundle := &types.AuditBundle{
		Cassette: &types.Cassette{
			ID:      "tui-test-01",
			Harness: "claude",
			Model:   "claude-sonnet-4-6",
			Turns: []types.Turn{
				{Index: 0, Provider: "anthropic", Usage: types.TokenUsage{InputTokens: 500, OutputTokens: 80}, ToolCalls: []types.ToolCall{{Name: "Read", TargetPath: "go.mod"}}},
				{Index: 1, Provider: "anthropic", Usage: types.TokenUsage{InputTokens: 700, OutputTokens: 90}},
			},
		},
		Friction: &types.FrictionReport{CassetteID: "tui-test-01", Score: 88, TotalTokens: 1370},
		Security: &types.SecurityReport{
			CassetteID: "tui-test-01",
			Passed:     true,
			CoverageMap: []types.DLPCoverageRow{
				{Host: "api.anthropic.com", Mode: "cloaked", CloakCount: 1},
			},
		},
		Replay: &types.ReplayReport{Plane: "B_vfs_cow", ExactHits: 1, BlockedCount: 1, UnifiedPatch: "--- a/x\n+++ b/x\n+ok\n"},
	}
	diff := &types.TrajectoryDiff{CassetteA: "base", CassetteB: "pr", FirstDivergenceIdx: 0}

	m := NewModel(bundle, diff, false)
	var out bytes.Buffer
	err := Run(m, strings.NewReader("j\n5\n4\n2\n3\n1\nq\n"), &out)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{"tui-test-01", "api.anthropic.com", "B_vfs_cow", "base", "selected=#1"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected TUI output to contain %q", want)
		}
	}
}
