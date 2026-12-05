package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func sampleBundleAndDiff() (*types.AuditBundle, *types.TrajectoryDiff) {
	b := &types.AuditBundle{
		Cassette: &types.Cassette{
			Version:   types.CassetteVersion,
			ID:        "demo-run-01",
			CreatedAt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
			Harness:   "claude",
			Model:     "claude-sonnet-4-6",
			Turns: []types.Turn{
				{Index: 0, Usage: types.TokenUsage{InputTokens: 1200, OutputTokens: 200, CacheReadTokens: 800, EstimatedCostUSD: 0.012}},
			},
			Summary: types.CassetteSummary{TurnCount: 1, ToolCallCount: 2, InputTokens: 1200, OutputTokens: 200, EstimatedCostUSD: 0.012},
		},
		Friction: &types.FrictionReport{
			CassetteID:          "demo-run-01",
			TotalTokens:         1400,
			DuplicateReadTokens: 450,
			WastedTokensTotal:   450,
			WastedPct:           32.1,
			EstimatedWasteUSD:   0.004,
			Score:               68,
			Findings: []types.FrictionFinding{
				{Kind: "duplicate_read", Severity: "high", TurnIndices: []int{0}, ToolName: "Read", Target: "main.go", RepeatedCount: 2, WastedTokens: 450, Suggestion: "Cache file read"},
			},
		},
		Security: &types.SecurityReport{
			CassetteID: "demo-run-01",
			RiskScore:  35,
			Passed:     false,
			Findings: []types.SecurityFinding{
				{RuleID: "github_pat", Category: "secret_egress", Severity: "critical", Action: "block", Host: "api.evil.icu", Snippet: "ghp_****", Blocked: true},
			},
			CoverageMap: []types.DLPCoverageRow{
				{Host: "api.anthropic.com", Mode: "cloaked", MatchedRuleCount: 0, CloakCount: 1},
				{Host: "api.evil.icu", Mode: "blocked", MatchedRuleCount: 1, RuleIDs: []string{"github_pat"}},
			},
		},
	}

	d := &types.TrajectoryDiff{
		CassetteA:          "base",
		CassetteB:          "pr",
		StepsA:             2,
		StepsB:             3,
		MatchCount:         2,
		InsertedLoopCount:  1,
		FirstDivergenceIdx: 1,
		SimilarityScore:    0.66,
		TokensA:            1000,
		TokensB:            1800,
		TokenDelta:         800,
		TokenDeltaPct:      80.0,
		GatePassed:         false,
		GateViolations:     []string{"token delta +80.0% exceeds threshold"},
		AlignedSteps: []types.AlignedStep{
			{AlignIndex: 0, Kind: "match", TurnA: 0, TurnB: 0, ToolA: "Read", ToolB: "Read", Similarity: 1.0, Severity: "info"},
			{AlignIndex: 1, Kind: "insert_b", TurnA: -1, TurnB: 0, ToolB: "Grep", Severity: "warn", Reason: "inserted loop"},
		},
	}
	return b, d
}

func TestAllRenderFormatsAndSafety(t *testing.T) {
	b, d := sampleBundleAndDiff()

	termInspect := RenderInspectTerminal(b, false)
	if !strings.Contains(termInspect, "demo-run-01") || !strings.Contains(termInspect, "api.evil.icu") {
		t.Fatalf("terminal inspect missing content:\n%s", termInspect)
	}
	termDiff := RenderDiffTerminal(d, false)
	if !strings.Contains(termDiff, "insert_b") && !strings.Contains(termDiff, "FAIL") && !strings.Contains(termDiff, "Grep") {
		t.Fatalf("terminal diff missing content:\n%s", termDiff)
	}

	mdInspect := RenderInspectMarkdown(b)
	mdDiff := RenderDiffMarkdown(d)
	if !strings.Contains(mdInspect, "|") || !strings.Contains(mdDiff, "##") {
		t.Fatalf("markdown output unexpected")
	}

	sarifStr, err := RenderSARIF(b, d)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(sarifStr), &parsed); err != nil || parsed["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF 2.1.0: err=%v out=%s", err, sarifStr)
	}

	html := RenderPortableHTML(b, d)
	if !strings.Contains(html, "<html") || strings.Contains(html, "https://cdn.") || strings.Contains(html, "unpkg.com") {
		t.Fatalf("portable HTML must be self-contained without CDN links")
	}

	svg1 := RenderFrictionSVG(b)
	svg2 := RenderDiffSVG(d)
	if !strings.Contains(svg1, "<svg") || !strings.Contains(svg2, "<svg") {
		t.Fatalf("SVG outputs missing <svg")
	}
}
