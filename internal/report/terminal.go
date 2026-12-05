package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiCyan   = "\x1b[36m"
)

type styler struct {
	color bool
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (s styler) heading(text string) string { return s.wrap(ansiBold+ansiCyan, text) }
func (s styler) ok(text string) string      { return s.wrap(ansiBold+ansiGreen, text) }
func (s styler) warn(text string) string    { return s.wrap(ansiBold+ansiYellow, text) }
func (s styler) bad(text string) string     { return s.wrap(ansiBold+ansiRed, text) }
func (s styler) info(text string) string    { return s.wrap(ansiBlue, text) }
func (s styler) dim(text string) string     { return s.wrap(ansiDim, text) }

// RenderInspectTerminal renders a human-readable terminal audit report for b.
// When color is false, no ANSI escape sequences are emitted.
func RenderInspectTerminal(b *types.AuditBundle, color bool) string {
	s := styler{color: color}
	if b == nil {
		return s.warn("No audit bundle available.") + "\n"
	}

	var out strings.Builder

	// 1. Session Summary
	out.WriteString(s.heading("=== WireVCR Session Summary ===") + "\n")
	if b.Cassette != nil {
		c := b.Cassette
		sum := c.Summary
		totalTok := totalCassetteTokens(c)
		fmt.Fprintf(&out, "Cassette   : %s", fallbackStr(c.ID, "(unnamed)"))
		if c.Label != "" {
			fmt.Fprintf(&out, " [%s]", c.Label)
		}
		out.WriteString("\n")
		fmt.Fprintf(&out, "Harness    : %s | Provider: %s | Model: %s\n",
			fallbackStr(c.Harness, "-"), fallbackStr(c.Provider, "-"), fallbackStr(c.Model, "-"))
		if c.Workspace != "" || c.GitCommit != "" {
			fmt.Fprintf(&out, "Workspace  : %s | Commit: %s\n",
				fallbackStr(c.Workspace, "-"), fallbackStr(shortHash(c.GitCommit), "-"))
		}
		fmt.Fprintf(&out, "Counts     : %d turns | %d tool calls | %d MCP events | %d errors\n",
			maxInt(sum.TurnCount, len(c.Turns)), sum.ToolCallCount, maxInt(sum.MCPEventCount, len(c.MCPEvents)), sum.ErrorCount)
		fmt.Fprintf(&out, "Tokens     : %s total (in=%s out=%s cache_create=%s cache_read=%s reason=%s)\n",
			formatInt(totalTok), formatInt(sum.InputTokens), formatInt(sum.OutputTokens),
			formatInt(sum.CacheCreationTokens), formatInt(sum.CacheReadTokens), formatInt(sum.ReasoningTokens))
		fmt.Fprintf(&out, "Cost / Lat : %s | %d ms | Cache busts: %d | Sanitized: %t\n",
			formatUSD(sum.EstimatedCostUSD), sum.TotalLatencyMs, sum.CacheBustCount, c.Sanitized)
	} else {
		out.WriteString("Cassette   : (none)\n")
	}

	if b.Assert != nil {
		status := s.ok("PASSED")
		if !b.Assert.Passed {
			status = s.bad(fmt.Sprintf("FAILED (exit %d)", b.Assert.ExitCode))
		}
		fmt.Fprintf(&out, "Assertions : %s\n", status)
		for _, v := range b.Assert.Violations {
			fmt.Fprintf(&out, "  - %s\n", v)
		}
	}
	out.WriteString("\n")

	// 2. Tokenflation / Friction Scorecard
	out.WriteString(s.heading("=== Tokenflation / Friction Scorecard ===") + "\n")
	if b.Friction != nil {
		f := b.Friction
		scoreBadge := s.ok(fmt.Sprintf("%d/100", f.Score))
		if f.Score < 50 {
			scoreBadge = s.bad(fmt.Sprintf("%d/100", f.Score))
		} else if f.Score < 80 {
			scoreBadge = s.warn(fmt.Sprintf("%d/100", f.Score))
		}
		fmt.Fprintf(&out, "Efficiency Score : %s | Wasted: %s / %s (%.1f%%) | Est. Waste: %s\n",
			scoreBadge, formatInt(f.WastedTokensTotal), formatInt(f.TotalTokens), f.WastedPct, formatUSD(f.EstimatedWasteUSD))

		for _, bucket := range frictionBuckets(f) {
			pct := 0.0
			if f.WastedTokensTotal > 0 {
				pct = float64(bucket.Tokens) * 100.0 / float64(f.WastedTokensTotal)
			}
			fmt.Fprintf(&out, "  %-16s %s %10s tok (%5.1f%%)\n",
				bucket.Label, asciiBar(pct, 18), formatInt(bucket.Tokens), pct)
		}
	} else {
		out.WriteString("No friction report.\n")
	}
	out.WriteString("\n")

	// 3. Prompt-Cache Busts
	out.WriteString(s.heading("=== Prompt-Cache Busts ===") + "\n")
	busts := collectTurnCacheBusts(b)
	if len(busts) == 0 {
		out.WriteString(s.ok("None detected.") + "\n")
	} else {
		for _, cb := range busts {
			fmt.Fprintf(&out, "  Turn %-3d | %-8s | %s | schema=%s sys=%s prefix=%s | cache_read=%s cache_create=%s\n",
				cb.TurnIndex, strings.ToUpper(fallbackStr(cb.Status, "bust")),
				fallbackStr(cb.Reason, "prefix/schema changed"),
				fallbackStr(shortHash(cb.SchemaHash), "-"),
				fallbackStr(shortHash(cb.SystemHash), "-"),
				fallbackStr(shortHash(cb.PrefixHash), "-"),
				formatInt(cb.CacheRead), formatInt(cb.CacheCreate))
		}
	}
	out.WriteString("\n")

	// 4. Top Waste Findings
	out.WriteString(s.heading("=== Top Waste Findings ===") + "\n")
	if b.Friction == nil || len(b.Friction.Findings) == 0 {
		out.WriteString(s.ok("No waste findings.") + "\n")
	} else {
		findings := sortedFrictionFindings(b.Friction.Findings)
		for i, wf := range findings {
			sev := formatSeverityTerminal(s, wf.Severity)
			target := fallbackStr(wf.Target, wf.ToolName)
			fmt.Fprintf(&out, "  %d. [%s] %-16s | turns=%v | count=%d | wasted=%s (%s) | target=%s\n",
				i+1, sev, wf.Kind, wf.TurnIndices, wf.RepeatedCount,
				formatInt(wf.WastedTokens), formatUSD(wf.WastedUSD), fallbackStr(target, "-"))
			if wf.Suggestion != "" {
				fmt.Fprintf(&out, "     %s %s\n", s.dim("fix:"), wf.Suggestion)
			}
		}
	}
	out.WriteString("\n")

	// 5. mcp.lock / Security Findings
	out.WriteString(s.heading("=== mcp.lock & Security Findings ===") + "\n")
	if b.Security != nil {
		sec := b.Security
		secStatus := s.ok("PASS")
		if !sec.Passed {
			secStatus = s.bad("FAIL")
		}
		fmt.Fprintf(&out, "Status: %s | Risk Score: %d/100 | Taint Elevated: %t | Slow-Drip Bytes: %s\n",
			secStatus, sec.RiskScore, sec.TaintElevated, formatInt(sec.SlowDripBytes))

		if len(sec.LockDrift) > 0 {
			out.WriteString(s.bad("mcp.lock Drift:") + "\n")
			for _, drift := range sec.LockDrift {
				fmt.Fprintf(&out, "  - %s\n", drift)
			}
		}
		if len(sec.Findings) == 0 {
			out.WriteString(s.ok("No security findings.") + "\n")
		} else {
			for i, sf := range sec.Findings {
				sev := formatSeverityTerminal(s, sf.Severity)
				blockedTag := "allowed"
				if sf.Blocked {
					blockedTag = "blocked"
				}
				fmt.Fprintf(&out, "  %d. [%s] %s (%s) | action=%s (%s) | turn=%d | host=%s | tool=%s\n",
					i+1, sev, sf.RuleID, sf.Category, strings.ToUpper(sf.Action), blockedTag,
					sf.TurnIndex, fallbackStr(sf.Host, "-"), fallbackStr(sf.ToolName, "-"))
				if sf.Snippet != "" {
					fmt.Fprintf(&out, "     snippet: %s\n", truncateText(singleLine(sf.Snippet), 120))
				}
			}
		}
	} else {
		out.WriteString("No security report.\n")
	}
	out.WriteString("\n")

	// 6. Per-Host DLP Coverage Table
	out.WriteString(s.heading("=== Per-Host DLP Coverage Table ===") + "\n")
	if b.Security == nil || len(b.Security.CoverageMap) == 0 {
		out.WriteString("No host DLP telemetry.\n")
	} else {
		fmt.Fprintf(&out, "  %-32s | %-13s | %-7s | %-6s | %-24s | %s\n",
			"HOST", "MODE", "MATCHED", "CLOAKS", "RULE IDS", "NOTE")
		fmt.Fprintf(&out, "  %s\n", strings.Repeat("-", 104))
		for _, row := range b.Security.CoverageMap {
			badge := dlpBadge(row.Mode)
			styledBadge := badge
			switch badge {
			case "BLOCKED":
				styledBadge = s.bad(fmt.Sprintf("%-13s", badge))
			case "REDACTED", "CLOAKED":
				styledBadge = s.ok(fmt.Sprintf("%-13s", badge))
			default:
				styledBadge = s.warn(fmt.Sprintf("%-13s", badge))
			}
			rules := strings.Join(row.RuleIDs, ",")
			if rules == "" {
				rules = "-"
			}
			fmt.Fprintf(&out, "  %-32s | %s | %-7d | %-6d | %-24s | %s\n",
				truncateText(row.Host, 32), styledBadge, row.MatchedRuleCount, row.CloakCount,
				truncateText(rules, 24), fallbackStr(row.Note, "-"))
		}
	}
	out.WriteString("\n")

	// 7. CoW VFS Replay Summary
	out.WriteString(s.heading("=== CoW VFS Replay Summary ===") + "\n")
	if b.Replay == nil {
		out.WriteString("No replay telemetry.\n")
	} else {
		r := b.Replay
		fmt.Fprintf(&out, "Plane: %s | Deterministic: %t | Exact: %d | VFS: %d | Fuzzy: %d | Blocked: %d\n",
			fallbackStr(r.Plane, "-"), r.Deterministic, r.ExactHits, r.VFSHits, r.FuzzyHits, r.BlockedCount)
		if len(r.Mutations) == 0 {
			out.WriteString("Mutations: none\n")
		} else {
			for _, m := range r.Mutations {
				fmt.Fprintf(&out, "  - %-8s %-40s (%dB -> %dB) %s\n",
					strings.ToUpper(m.Op), m.Path, m.OldBytes, m.NewBytes, m.Reason)
			}
		}
	}

	return out.String()
}

// RenderDiffTerminal renders a structural Needleman-Wunsch trajectory diff for terminal output.
func RenderDiffTerminal(d *types.TrajectoryDiff, color bool) string {
	s := styler{color: color}
	if d == nil {
		return s.warn("No trajectory diff available.") + "\n"
	}

	var out strings.Builder
	out.WriteString(s.heading("=== WireVCR Trajectory Diff ===") + "\n")
	gateBadge := s.ok("PASS")
	if !d.GatePassed {
		gateBadge = s.bad("FAIL")
	}
	fmt.Fprintf(&out, "Baseline A : %s (%d steps)\n", fallbackStr(d.CassetteA, "-"), d.StepsA)
	fmt.Fprintf(&out, "Candidate B: %s (%d steps)\n", fallbackStr(d.CassetteB, "-"), d.StepsB)
	fmt.Fprintf(&out, "Gate       : %s | Similarity: %.1f%% | Match: %d | Drift: %d | Inserted Loops: %d\n",
		gateBadge, d.SimilarityScore*100.0, d.MatchCount, d.DriftCount, d.InsertedLoopCount)
	if len(d.GateViolations) > 0 {
		out.WriteString(s.bad("Gate Violations:") + "\n")
		for _, v := range d.GateViolations {
			fmt.Fprintf(&out, "  - %s\n", v)
		}
	}
	out.WriteString("\n")

	// First Divergence Turn
	out.WriteString(s.heading("=== First Divergence ===") + "\n")
	if d.FirstDivergenceIdx < 0 {
		out.WriteString(s.ok("None (trajectories match identically).") + "\n")
	} else {
		divSummary := findDivergenceSummary(d)
		fmt.Fprintf(&out, "First Divergence Index: #%d (%s)\n", d.FirstDivergenceIdx, divSummary)
	}
	out.WriteString("\n")

	// Token / Cost / Friction Deltas
	out.WriteString(s.heading("=== Token, Cost & Friction Deltas ===") + "\n")
	fmt.Fprintf(&out, "Tokens   : %s -> %s (%+d / %+.1f%%)\n",
		formatInt(d.TokensA), formatInt(d.TokensB), d.TokenDelta, d.TokenDeltaPct)
	fmt.Fprintf(&out, "Cost     : %s -> %s (%s)\n",
		formatUSD(d.CostAUSD), formatUSD(d.CostBUSD), formatSignedUSD(d.CostDeltaUSD))
	fmt.Fprintf(&out, "Latency  : %+d ms\n", d.LatencyDeltaMs)
	fmt.Fprintf(&out, "Friction : wasted %+d tok (%+.1f%%) | score delta %+d",
		d.FrictionDelta.WastedTokensDelta, d.FrictionDelta.WastedPctDelta, d.FrictionDelta.ScoreDelta)
	if d.FrictionA != nil && d.FrictionB != nil {
		fmt.Fprintf(&out, " (%d -> %d)", d.FrictionA.Score, d.FrictionB.Score)
	}
	out.WriteString("\n\n")

	// Cache-Bust Breakpoints
	out.WriteString(s.heading("=== Cache-Bust Breakpoints ===") + "\n")
	if len(d.CacheBusts) == 0 {
		out.WriteString(s.ok("None detected.") + "\n")
	} else {
		for _, cb := range d.CacheBusts {
			fmt.Fprintf(&out, "  Run %-1s Turn %-3d | %-12s | lost=%s tok | %s -> %s | %s\n",
				fallbackStr(cb.Run, "-"), cb.TurnIndex, cb.Component, formatInt(cb.LostReadTokens),
				fallbackStr(shortHash(cb.PrevHash), "-"), fallbackStr(shortHash(cb.NewHash), "-"), cb.Detail)
		}
	}
	out.WriteString("\n")

	// Needleman-Wunsch Side-by-Side Step Alignment Table
	out.WriteString(s.heading("=== Needleman-Wunsch Step Alignment ===") + "\n")
	if len(d.AlignedSteps) == 0 {
		out.WriteString("No aligned steps.\n")
	} else {
		fmt.Fprintf(&out, "  %-4s | %-10s | %-28s | %-28s | %-6s | %-8s | %s\n",
			"#", "KIND", "RUN A (TURN/TOOL/TARGET)", "RUN B (TURN/TOOL/TARGET)", "SIM", "SEV", "REASON / DELTAS")
		fmt.Fprintf(&out, "  %s\n", strings.Repeat("-", 116))
		for _, step := range d.AlignedSteps {
			kindStr := strings.ToUpper(step.Kind)
			switch step.Kind {
			case "match":
				kindStr = s.ok(fmt.Sprintf("%-10s", kindStr))
			case "drift", "substitute":
				kindStr = s.warn(fmt.Sprintf("%-10s", kindStr))
			default:
				kindStr = s.bad(fmt.Sprintf("%-10s", kindStr))
			}
			left := formatSideStep(step.TurnA, step.ToolA, step.TargetA)
			right := formatSideStep(step.TurnB, step.ToolB, step.TargetB)
			notes := formatStepNotes(step)
			fmt.Fprintf(&out, "  %-4d | %s | %-28s | %-28s | %5.0f%% | %-8s | %s\n",
				step.AlignIndex, kindStr, truncateText(left, 28), truncateText(right, 28),
				step.Similarity*100.0, strings.ToUpper(fallbackStr(step.Severity, "info")), notes)
		}
	}

	return out.String()
}

// --- Shared package helpers ---

type frictionBucket struct {
	Key    string
	Label  string
	Tokens int
	Color  string
}

func frictionBuckets(f *types.FrictionReport) []frictionBucket {
	if f == nil {
		return nil
	}
	return []frictionBucket{
		{Key: "schema_tax", Label: "Schema Tax", Tokens: f.SchemaTaxTokens, Color: "#58a6ff"},
		{Key: "duplicate_read", Label: "Duplicate Read", Tokens: f.DuplicateReadTokens, Color: "#d29922"},
		{Key: "grep_thrash", Label: "Grep Thrash", Tokens: f.GrepThrashTokens, Color: "#f0883e"},
		{Key: "oversized_bloat", Label: "Oversized Bloat", Tokens: f.OversizedBloatTokens, Color: "#bc8cff"},
		{Key: "failed_loop", Label: "Failed Loop", Tokens: f.FailedLoopTokens, Color: "#f85149"},
		{Key: "cache_bust", Label: "Cache Bust", Tokens: f.CacheBustPenaltyTokens, Color: "#ff7b72"},
	}
}

type turnBustRow struct {
	TurnIndex   int
	Status      string
	Reason      string
	SchemaHash  string
	SystemHash  string
	PrefixHash  string
	CacheRead   int
	CacheCreate int
}

func collectTurnCacheBusts(b *types.AuditBundle) []turnBustRow {
	if b == nil || b.Cassette == nil {
		return nil
	}
	var rows []turnBustRow
	seen := make(map[int]bool)
	for _, t := range b.Cassette.Turns {
		if strings.EqualFold(t.CacheStatus, "bust") || t.CacheBustReason != "" {
			seen[t.Index] = true
			rows = append(rows, turnBustRow{
				TurnIndex:   t.Index,
				Status:      fallbackStr(t.CacheStatus, "bust"),
				Reason:      t.CacheBustReason,
				SchemaHash:  t.SchemaHash,
				SystemHash:  t.SystemHash,
				PrefixHash:  t.PrefixHash,
				CacheRead:   t.Usage.CacheReadTokens,
				CacheCreate: t.Usage.CacheCreationTokens,
			})
		}
	}
	if b.Friction != nil {
		for _, f := range b.Friction.Findings {
			if f.Kind != "cache_bust" {
				continue
			}
			for _, idx := range f.TurnIndices {
				if seen[idx] {
					continue
				}
				seen[idx] = true
				rows = append(rows, turnBustRow{
					TurnIndex: idx,
					Status:    "bust",
					Reason:    f.Suggestion,
				})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].TurnIndex < rows[j].TurnIndex })
	return rows
}

func sortedFrictionFindings(in []types.FrictionFinding) []types.FrictionFinding {
	out := make([]types.FrictionFinding, len(in))
	copy(out, in)
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if si != sj {
			return si > sj
		}
		return out[i].WastedTokens > out[j].WastedTokens
	})
	return out
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func formatSeverityTerminal(s styler, sev string) string {
	upper := strings.ToUpper(fallbackStr(sev, "INFO"))
	switch strings.ToLower(sev) {
	case "critical", "high":
		return s.bad(upper)
	case "medium":
		return s.warn(upper)
	default:
		return s.info(upper)
	}
}

func dlpBadge(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "blocked", "block":
		return "BLOCKED"
	case "redacted", "redact":
		return "REDACTED"
	case "cloaked", "cloak":
		return "CLOAKED"
	case "forwarded_raw", "allow", "raw":
		return "FORWARDED_RAW"
	default:
		if mode == "" {
			return "FORWARDED_RAW"
		}
		return strings.ToUpper(mode)
	}
}

func totalCassetteTokens(c *types.Cassette) int {
	if c == nil {
		return 0
	}
	s := c.Summary
	total := s.InputTokens + s.OutputTokens + s.CacheCreationTokens + s.CacheReadTokens + s.ReasoningTokens
	if total == 0 && len(c.Turns) > 0 {
		for _, t := range c.Turns {
			total += t.Usage.InputTokens + t.Usage.OutputTokens + t.Usage.CacheCreationTokens + t.Usage.CacheReadTokens + t.Usage.ReasoningTokens
		}
	}
	return total
}

func findDivergenceSummary(d *types.TrajectoryDiff) string {
	if d == nil || d.FirstDivergenceIdx < 0 {
		return "none"
	}
	for _, st := range d.AlignedSteps {
		if st.AlignIndex == d.FirstDivergenceIdx || st.TurnA == d.FirstDivergenceIdx || st.TurnB == d.FirstDivergenceIdx {
			return fmt.Sprintf("kind=%s, turnA=%d (%s) vs turnB=%d (%s)%s",
				st.Kind, st.TurnA, fallbackStr(st.ToolA, "-"), st.TurnB, fallbackStr(st.ToolB, "-"),
				func() string {
					if st.Reason != "" {
						return ", reason=" + st.Reason
					}
					return ""
				}())
		}
	}
	return fmt.Sprintf("turn %d", d.FirstDivergenceIdx)
}

func formatSideStep(turn int, tool, target string) string {
	if tool == "" && target == "" && turn <= 0 {
		return "(gap)"
	}
	if target == "" {
		return fmt.Sprintf("T%d %s", turn, fallbackStr(tool, "-"))
	}
	return fmt.Sprintf("T%d %s:%s", turn, fallbackStr(tool, "-"), target)
}

func formatStepNotes(st types.AlignedStep) string {
	var parts []string
	if st.Reason != "" {
		parts = append(parts, st.Reason)
	}
	if len(st.ArgDeltas) > 0 {
		var deltas []string
		for _, ad := range st.ArgDeltas {
			deltas = append(deltas, fmt.Sprintf("%s:%q->%q", ad.Key, truncateText(ad.ValA, 20), truncateText(ad.ValB, 20)))
		}
		parts = append(parts, "args["+strings.Join(deltas, ", ")+"]")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

func asciiBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int((pct / 100.0) * float64(width))
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("#", filled) + strings.Repeat(".", width-filled) + "]"
}

func formatInt(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	raw := fmt.Sprintf("%d", n)
	if len(raw) <= 3 {
		if neg {
			return "-" + raw
		}
		return raw
	}
	var out []byte
	rem := len(raw) % 3
	if rem > 0 {
		out = append(out, raw[:rem]...)
	}
	for i := rem; i < len(raw); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, raw[i:i+3]...)
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}

func formatUSD(v float64) string {
	if v < 0 {
		return fmt.Sprintf("-$%.4f", -v)
	}
	return fmt.Sprintf("$%.4f", v)
}

func formatSignedUSD(v float64) string {
	if v >= 0 {
		return fmt.Sprintf("+$%.4f", v)
	}
	return fmt.Sprintf("-$%.4f", -v)
}

func fallbackStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 10 {
		return h[:10]
	}
	return h
}

func truncateText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func singleLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
