package report

import (
	"fmt"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// RenderInspectMarkdown renders a clean GitHub-Flavored Markdown audit report
// suitable for $GITHUB_STEP_SUMMARY and PR comments.
func RenderInspectMarkdown(b *types.AuditBundle) string {
	if b == nil {
		return "## WireVCR Audit Report\n\n_No audit bundle provided._\n"
	}

	var out strings.Builder
	out.WriteString("## WireVCR Audit Report\n\n")

	// Session Summary
	out.WriteString("### Session Summary\n\n")
	if b.Cassette != nil {
		c := b.Cassette
		sum := c.Summary
		totalTok := totalCassetteTokens(c)
		out.WriteString("| Field | Value |\n| --- | --- |\n")
		fmt.Fprintf(&out, "| Cassette | `%s` |\n", mdCell(fallbackStr(c.ID, "unnamed")))
		fmt.Fprintf(&out, "| Harness / Provider / Model | `%s` / `%s` / `%s` |\n",
			mdCell(fallbackStr(c.Harness, "-")), mdCell(fallbackStr(c.Provider, "-")), mdCell(fallbackStr(c.Model, "-")))
		fmt.Fprintf(&out, "| Turns / Tool Calls / MCP Events | %d / %d / %d |\n",
			maxInt(sum.TurnCount, len(c.Turns)), sum.ToolCallCount, maxInt(sum.MCPEventCount, len(c.MCPEvents)))
		fmt.Fprintf(&out, "| Tokens (Total / In / Out / CacheRead / CacheCreate) | %s / %s / %s / %s / %s |\n",
			formatInt(totalTok), formatInt(sum.InputTokens), formatInt(sum.OutputTokens),
			formatInt(sum.CacheReadTokens), formatInt(sum.CacheCreationTokens))
		fmt.Fprintf(&out, "| Estimated Cost / Latency | %s / %d ms |\n", formatUSD(sum.EstimatedCostUSD), sum.TotalLatencyMs)
		fmt.Fprintf(&out, "| Errors / Cache Busts / Sanitized | %d / %d / %t |\n\n", sum.ErrorCount, sum.CacheBustCount, c.Sanitized)
	} else {
		out.WriteString("_No cassette metadata._\n\n")
	}

	if b.Assert != nil {
		badge := "PASSED"
		if !b.Assert.Passed {
			badge = fmt.Sprintf("FAILED (exit %d)", b.Assert.ExitCode)
		}
		fmt.Fprintf(&out, "**Gate Assertions:** `%s`\n\n", badge)
		for _, v := range b.Assert.Violations {
			fmt.Fprintf(&out, "- %s\n", singleLine(v))
		}
		if len(b.Assert.Violations) > 0 {
			out.WriteString("\n")
		}
	}

	// Tokenflation / Friction Scorecard
	out.WriteString("### Tokenflation & Friction Scorecard\n\n")
	if b.Friction != nil {
		f := b.Friction
		fmt.Fprintf(&out, "- **Efficiency Score:** `%d/100`\n", f.Score)
		fmt.Fprintf(&out, "- **Wasted Tokens:** %s / %s (%.1f%%) — Est. Waste: %s\n\n",
			formatInt(f.WastedTokensTotal), formatInt(f.TotalTokens), f.WastedPct, formatUSD(f.EstimatedWasteUSD))
		out.WriteString("| Waste Category | Tokens | Share of Waste |\n| --- | ---: | ---: |\n")
		for _, bucket := range frictionBuckets(f) {
			pct := 0.0
			if f.WastedTokensTotal > 0 {
				pct = float64(bucket.Tokens) * 100.0 / float64(f.WastedTokensTotal)
			}
			fmt.Fprintf(&out, "| %s | %s | %.1f%% |\n", bucket.Label, formatInt(bucket.Tokens), pct)
		}
		out.WriteString("\n")
	} else {
		out.WriteString("_No friction report._\n\n")
	}

	// Prompt-Cache Busts
	out.WriteString("### Prompt-Cache Busts\n\n")
	busts := collectTurnCacheBusts(b)
	if len(busts) == 0 {
		out.WriteString("_None detected._\n\n")
	} else {
		out.WriteString("| Turn | Status | Reason | Schema / System / Prefix | Cache Read / Create |\n| ---: | --- | --- | --- | --- |\n")
		for _, cb := range busts {
			fmt.Fprintf(&out, "| %d | `%s` | %s | `%s` / `%s` / `%s` | %s / %s |\n",
				cb.TurnIndex, mdCell(strings.ToUpper(fallbackStr(cb.Status, "bust"))),
				mdCell(fallbackStr(cb.Reason, "prefix/schema changed")),
				mdCell(fallbackStr(shortHash(cb.SchemaHash), "-")),
				mdCell(fallbackStr(shortHash(cb.SystemHash), "-")),
				mdCell(fallbackStr(shortHash(cb.PrefixHash), "-")),
				formatInt(cb.CacheRead), formatInt(cb.CacheCreate))
		}
		out.WriteString("\n")
	}

	// Top Waste Findings
	out.WriteString("### Top Waste Findings\n\n")
	if b.Friction == nil || len(b.Friction.Findings) == 0 {
		out.WriteString("_No waste findings._\n\n")
	} else {
		out.WriteString("| Severity | Kind | Turns | Count | Wasted Tokens | Wasted USD | Target | Suggestion |\n| --- | --- | --- | ---: | ---: | ---: | --- | --- |\n")
		for _, wf := range sortedFrictionFindings(b.Friction.Findings) {
			target := fallbackStr(wf.Target, wf.ToolName)
			fmt.Fprintf(&out, "| `%s` | `%s` | `%v` | %d | %s | %s | `%s` | %s |\n",
				mdCell(strings.ToUpper(wf.Severity)), mdCell(wf.Kind), wf.TurnIndices,
				wf.RepeatedCount, formatInt(wf.WastedTokens), formatUSD(wf.WastedUSD),
				mdCell(fallbackStr(target, "-")), mdCell(fallbackStr(wf.Suggestion, "-")))
		}
		out.WriteString("\n")
	}

	// Security & mcp.lock Findings
	out.WriteString("### Security & `mcp.lock` Findings\n\n")
	if b.Security != nil {
		sec := b.Security
		status := "PASS"
		if !sec.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&out, "- **Status:** `%s` | **Risk Score:** `%d/100` | **Taint Elevated:** `%t` | **Slow-Drip Bytes:** %s\n\n",
			status, sec.RiskScore, sec.TaintElevated, formatInt(sec.SlowDripBytes))

		if len(sec.LockDrift) > 0 {
			out.WriteString("**`mcp.lock` Drift:**\n")
			for _, drift := range sec.LockDrift {
				fmt.Fprintf(&out, "- `%s`\n", mdCell(drift))
			}
			out.WriteString("\n")
		}

		if len(sec.Findings) == 0 {
			out.WriteString("_No security findings._\n\n")
		} else {
			out.WriteString("| Severity | Rule ID | Category | Action | Blocked | Turn | Host | Tool | Snippet |\n| --- | --- | --- | --- | --- | ---: | --- | --- | --- |\n")
			for _, sf := range sec.Findings {
				fmt.Fprintf(&out, "| `%s` | `%s` | `%s` | `%s` | %t | %d | `%s` | `%s` | %s |\n",
					mdCell(strings.ToUpper(sf.Severity)), mdCell(sf.RuleID), mdCell(sf.Category),
					mdCell(strings.ToUpper(sf.Action)), sf.Blocked, sf.TurnIndex,
					mdCell(fallbackStr(sf.Host, "-")), mdCell(fallbackStr(sf.ToolName, "-")),
					mdCell(truncateText(singleLine(sf.Snippet), 80)))
			}
			out.WriteString("\n")
		}
	} else {
		out.WriteString("_No security report._\n\n")
	}

	// Per-Host DLP Coverage Table
	out.WriteString("### Per-Host DLP Coverage\n\n")
	if b.Security == nil || len(b.Security.CoverageMap) == 0 {
		out.WriteString("_No host DLP coverage data._\n\n")
	} else {
		out.WriteString("| Host | Mode | Matched Rules | Cloak Count | Rule IDs | Note |\n| --- | --- | ---: | ---: | --- | --- |\n")
		for _, row := range b.Security.CoverageMap {
			rules := strings.Join(row.RuleIDs, ", ")
			fmt.Fprintf(&out, "| `%s` | `%s` | %d | %d | `%s` | %s |\n",
				mdCell(row.Host), dlpBadge(row.Mode), row.MatchedRuleCount, row.CloakCount,
				mdCell(fallbackStr(rules, "-")), mdCell(fallbackStr(row.Note, "-")))
		}
		out.WriteString("\n")
	}

	// CoW VFS Replay Summary
	if b.Replay != nil {
		r := b.Replay
		out.WriteString("### CoW VFS Replay Summary\n\n")
		fmt.Fprintf(&out, "- **Plane:** `%s` | **Deterministic:** `%t` | **Exact Hits:** %d | **VFS Hits:** %d | **Fuzzy Hits:** %d | **Blocked:** %d\n\n",
			mdCell(fallbackStr(r.Plane, "-")), r.Deterministic, r.ExactHits, r.VFSHits, r.FuzzyHits, r.BlockedCount)
		if len(r.Mutations) > 0 {
			out.WriteString("| Op | Path | Old Bytes | New Bytes | Reason |\n| --- | --- | ---: | ---: | --- |\n")
			for _, m := range r.Mutations {
				fmt.Fprintf(&out, "| `%s` | `%s` | %d | %d | %s |\n",
					mdCell(strings.ToUpper(m.Op)), mdCell(m.Path), m.OldBytes, m.NewBytes, mdCell(fallbackStr(m.Reason, "-")))
			}
			out.WriteString("\n")
		}
	}

	return out.String()
}

// RenderDiffMarkdown renders a clean PR comment / $GITHUB_STEP_SUMMARY Markdown diff report.
func RenderDiffMarkdown(d *types.TrajectoryDiff) string {
	if d == nil {
		return "## WireVCR Trajectory Diff\n\n_No trajectory diff provided._\n"
	}

	var out strings.Builder
	out.WriteString("## WireVCR Trajectory Diff\n\n")

	gate := "PASS"
	if !d.GatePassed {
		gate = "FAIL"
	}
	fmt.Fprintf(&out, "**Gate:** `%s` | **Baseline A:** `%s` | **Candidate B:** `%s`\n\n",
		gate, mdCell(fallbackStr(d.CassetteA, "-")), mdCell(fallbackStr(d.CassetteB, "-")))

	if len(d.GateViolations) > 0 {
		out.WriteString("**Gate Violations:**\n")
		for _, v := range d.GateViolations {
			fmt.Fprintf(&out, "- %s\n", singleLine(v))
		}
		out.WriteString("\n")
	}

	firstDiv := "None (identical)"
	if d.FirstDivergenceIdx >= 0 {
		firstDiv = fmt.Sprintf("#%d (%s)", d.FirstDivergenceIdx, findDivergenceSummary(d))
	}

	out.WriteString("### Summary & Deltas\n\n")
	out.WriteString("| Metric | Value |\n| --- | --- |\n")
	fmt.Fprintf(&out, "| First Divergence | %s |\n", mdCell(firstDiv))
	fmt.Fprintf(&out, "| Similarity Score | %.1f%% |\n", d.SimilarityScore*100.0)
	fmt.Fprintf(&out, "| Steps (A / B / Match / Drift / Inserted Loops) | %d / %d / %d / %d / %d |\n",
		d.StepsA, d.StepsB, d.MatchCount, d.DriftCount, d.InsertedLoopCount)
	fmt.Fprintf(&out, "| Tokens (A -> B / Delta) | %s -> %s (`%+d` / `%+.1f%%`) |\n",
		formatInt(d.TokensA), formatInt(d.TokensB), d.TokenDelta, d.TokenDeltaPct)
	fmt.Fprintf(&out, "| Cost (A -> B / Delta) | %s -> %s (`%s`) |\n",
		formatUSD(d.CostAUSD), formatUSD(d.CostBUSD), formatSignedUSD(d.CostDeltaUSD))
	fmt.Fprintf(&out, "| Latency Delta | `%+d ms` |\n", d.LatencyDeltaMs)
	fmt.Fprintf(&out, "| Friction Delta (Wasted Tok / Wasted %% / Score) | `%+d` / `%+.1f%%` / `%+d` |\n\n",
		d.FrictionDelta.WastedTokensDelta, d.FrictionDelta.WastedPctDelta, d.FrictionDelta.ScoreDelta)

	out.WriteString("### Cache-Bust Breakpoints\n\n")
	if len(d.CacheBusts) == 0 {
		out.WriteString("_None detected._\n\n")
	} else {
		out.WriteString("| Run | Turn | Component | Lost Read Tokens | Hash Change | Detail |\n| --- | ---: | --- | ---: | --- | --- |\n")
		for _, cb := range d.CacheBusts {
			fmt.Fprintf(&out, "| `%s` | %d | `%s` | %s | `%s` -> `%s` | %s |\n",
				mdCell(fallbackStr(cb.Run, "-")), cb.TurnIndex, mdCell(cb.Component),
				formatInt(cb.LostReadTokens), mdCell(fallbackStr(shortHash(cb.PrevHash), "-")),
				mdCell(fallbackStr(shortHash(cb.NewHash), "-")), mdCell(cb.Detail))
		}
		out.WriteString("\n")
	}

	out.WriteString("### Needleman-Wunsch Step Alignment\n\n")
	if len(d.AlignedSteps) == 0 {
		out.WriteString("_No aligned steps._\n\n")
	} else {
		out.WriteString("| # | Kind | Run A | Run B | Similarity | Severity | Reason / Arg Deltas |\n| ---: | --- | --- | --- | ---: | --- | --- |\n")
		for _, st := range d.AlignedSteps {
			left := formatSideStep(st.TurnA, st.ToolA, st.TargetA)
			right := formatSideStep(st.TurnB, st.ToolB, st.TargetB)
			notes := formatStepNotes(st)
			fmt.Fprintf(&out, "| %d | `%s` | `%s` | `%s` | %.0f%% | `%s` | %s |\n",
				st.AlignIndex, mdCell(strings.ToUpper(st.Kind)), mdCell(left), mdCell(right),
				st.Similarity*100.0, mdCell(strings.ToUpper(fallbackStr(st.Severity, "info"))), mdCell(notes))
		}
		out.WriteString("\n")
	}

	return out.String()
}

func mdCell(s string) string {
	s = singleLine(s)
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}
