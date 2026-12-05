// Package friction quantifies Tokenflation, prompt-cache busts, and CI assertion gates.
package friction

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

const (
	// OversizedResultBytes is the 16 KB threshold above which tool results create context bloat.
	OversizedResultBytes = 16 * 1024
	// DefaultBytesPerToken is the deterministic fallback heuristic when provider token counts are absent.
	DefaultBytesPerToken = 4
)

type modelRate struct {
	inputPerMTok  float64
	outputPerMTok float64
}

// ModelRatesUSDPerMTok returns the estimated USD per 1M input and output tokens for a model.
func ModelRatesUSDPerMTok(model string) (inputRate, outputRate float64) {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	// Anthropic Claude family
	case strings.Contains(m, "opus"):
		return 15.0, 75.0
	case strings.Contains(m, "haiku"):
		return 0.80, 4.0
	case strings.Contains(m, "sonnet") || strings.Contains(m, "claude"):
		return 3.0, 15.0

	// OpenAI family (match more specific suffixes before prefixes)
	case strings.Contains(m, "gpt-4o-mini"):
		return 0.15, 0.60
	case strings.Contains(m, "gpt-4o"):
		return 2.50, 10.0
	case strings.Contains(m, "gpt-5"):
		return 1.25, 10.0
	case strings.Contains(m, "o4-mini") || strings.Contains(m, "o3-mini"):
		return 1.10, 4.40
	case strings.Contains(m, "o3"):
		return 2.0, 8.0

	// Google Gemini family (2.5 / 3.x Pro / Flash)
	case strings.Contains(m, "flash-lite"):
		return 0.075, 0.30
	case strings.Contains(m, "flash"):
		return 0.30, 2.50
	case strings.Contains(m, "gemini") && strings.Contains(m, "pro"):
		return 1.25, 10.0
	case strings.Contains(m, "gemini"):
		return 0.30, 2.50

	default:
		return 3.0, 15.0
	}
}

// EstimateTurnCostUSD computes estimated USD cost for a single turn's token usage.
// Cache reads are billed at 0.1x input rate and cache creations at 1.25x input rate.
func EstimateTurnCostUSD(model string, u types.TokenUsage) float64 {
	inRate, outRate := ModelRatesUSDPerMTok(model)
	inTok := max(0, u.InputTokens)
	cacheWriteTok := max(0, u.CacheCreationTokens)
	cacheReadTok := max(0, u.CacheReadTokens)
	outTok := max(0, u.OutputTokens) + max(0, u.ReasoningTokens)

	cost := (float64(inTok)*inRate +
		float64(cacheWriteTok)*inRate*1.25 +
		float64(cacheReadTok)*inRate*0.10 +
		float64(outTok)*outRate) / 1_000_000.0
	return cost
}

type flatToolCall struct {
	turnIdx int
	callIdx int
	turn    types.Turn
	call    types.ToolCall
	result  types.ToolResult
	hasRes  bool
}

// Analyze inspects a cassette for all 6 deterministic Tokenflation & friction categories.
func Analyze(c *types.Cassette) *types.FrictionReport {
	if c == nil {
		return &types.FrictionReport{Score: 100}
	}

	report := &types.FrictionReport{
		CassetteID: c.ID,
	}

	var totalInputTok int
	for _, t := range c.Turns {
		model := t.Model
		if model == "" {
			model = c.Model
		}
		turnTok := turnTotalTokens(t)
		report.TotalTokens += turnTok
		totalInputTok += turnInputTokens(t)

		if t.Usage.EstimatedCostUSD > 0 {
			report.TotalCostUSD += t.Usage.EstimatedCostUSD
		} else {
			report.TotalCostUSD += EstimateTurnCostUSD(model, t.Usage)
		}
	}
	if len(c.Turns) == 0 {
		report.TotalTokens = max(0, c.Summary.InputTokens+c.Summary.OutputTokens+
			c.Summary.CacheCreationTokens+c.Summary.CacheReadTokens+c.Summary.ReasoningTokens)
		totalInputTok = max(0, c.Summary.InputTokens+c.Summary.CacheCreationTokens+c.Summary.CacheReadTokens)
		if c.Summary.EstimatedCostUSD > 0 {
			report.TotalCostUSD = c.Summary.EstimatedCostUSD
		} else if report.TotalTokens > 0 {
			report.TotalCostUSD = EstimateTurnCostUSD(c.Model, types.TokenUsage{
				InputTokens:         c.Summary.InputTokens,
				OutputTokens:        c.Summary.OutputTokens,
				CacheCreationTokens: c.Summary.CacheCreationTokens,
				CacheReadTokens:     c.Summary.CacheReadTokens,
				ReasoningTokens:     c.Summary.ReasoningTokens,
			})
		}
	}

	avgTokenCost := 0.0
	if report.TotalTokens > 0 && report.TotalCostUSD > 0 {
		avgTokenCost = report.TotalCostUSD / float64(report.TotalTokens)
	} else {
		inRate, _ := ModelRatesUSDPerMTok(c.Model)
		avgTokenCost = inRate / 1_000_000.0
	}

	flat := flattenToolCalls(c)

	// 1. schema_tax
	if f, tokens := analyzeSchemaTax(c, totalInputTok, avgTokenCost); f != nil {
		report.SchemaTaxTokens = tokens
		report.Findings = append(report.Findings, *f)
	}

	// 2. duplicate_read
	dupFindings, dupTokens := analyzeDuplicateReads(flat, avgTokenCost)
	report.DuplicateReadTokens = dupTokens
	report.Findings = append(report.Findings, dupFindings...)

	// 3. grep_thrash
	grepFindings, grepTokens := analyzeGrepThrash(flat, avgTokenCost)
	report.GrepThrashTokens = grepTokens
	report.Findings = append(report.Findings, grepFindings...)

	// 4. oversized_bloat
	bloatFindings, bloatTokens := analyzeOversizedBloat(c, avgTokenCost)
	report.OversizedBloatTokens = bloatTokens
	report.Findings = append(report.Findings, bloatFindings...)

	// 5. failed_loop
	loopFindings, loopTokens := analyzeFailedLoops(flat, avgTokenCost)
	report.FailedLoopTokens = loopTokens
	report.Findings = append(report.Findings, loopFindings...)

	// 6. cache_bust
	bustFindings, bustTokens := analyzeCacheBusts(c, avgTokenCost)
	report.CacheBustPenaltyTokens = bustTokens
	report.Findings = append(report.Findings, bustFindings...)

	rawWasted := report.SchemaTaxTokens +
		report.DuplicateReadTokens +
		report.GrepThrashTokens +
		report.OversizedBloatTokens +
		report.FailedLoopTokens +
		report.CacheBustPenaltyTokens

	if report.TotalTokens > 0 && rawWasted > report.TotalTokens {
		report.WastedTokensTotal = report.TotalTokens
	} else {
		report.WastedTokensTotal = rawWasted
	}

	if report.TotalTokens > 0 {
		report.WastedPct = (float64(report.WastedTokensTotal) / float64(report.TotalTokens)) * 100.0
	}

	var sumWasteUSD float64
	for _, f := range report.Findings {
		sumWasteUSD += f.WastedUSD
	}
	if rawWasted > 0 && report.WastedTokensTotal < rawWasted {
		sumWasteUSD = sumWasteUSD * (float64(report.WastedTokensTotal) / float64(rawWasted))
	}
	if report.TotalCostUSD > 0 && sumWasteUSD > report.TotalCostUSD {
		sumWasteUSD = report.TotalCostUSD
	}
	report.EstimatedWasteUSD = sumWasteUSD

	report.Score = computeScore(report.WastedPct, report.Findings)
	return report
}

// DetectCacheBusts scans consecutive turns in c for prompt-cache invalidations.
func DetectCacheBusts(runLabel string, c *types.Cassette) []types.CacheBustEvent {
	if c == nil || len(c.Turns) < 2 {
		return nil
	}
	var events []types.CacheBustEvent
	for i := 1; i < len(c.Turns); i++ {
		prev := c.Turns[i-1]
		curr := c.Turns[i]

		drifted := collectDriftedComponents(prev, curr)
		dropped := (prev.Usage.CacheReadTokens > 0 && curr.Usage.CacheReadTokens < prev.Usage.CacheReadTokens) ||
			strings.EqualFold(curr.CacheStatus, "bust")

		if !dropped {
			continue
		}
		if len(drifted) == 0 && !strings.EqualFold(curr.CacheStatus, "bust") {
			continue
		}

		lost := prev.Usage.CacheReadTokens - curr.Usage.CacheReadTokens
		if lost <= 0 && curr.Usage.CacheCreationTokens > 0 {
			lost = curr.Usage.CacheCreationTokens
		}
		if lost <= 0 {
			lost = curr.Usage.InputTokens
		}

		comp, prevHash, newHash := primaryDriftComponent(prev, curr, drifted)
		detail := fmt.Sprintf("cache read dropped %d -> %d (%s hash drifted)", prev.Usage.CacheReadTokens, curr.Usage.CacheReadTokens, comp)
		if curr.CacheBustReason != "" {
			detail = curr.CacheBustReason
		} else if len(drifted) > 1 {
			detail = fmt.Sprintf("cache read dropped %d -> %d (drifted: %s)", prev.Usage.CacheReadTokens, curr.Usage.CacheReadTokens, strings.Join(drifted, ", "))
		}

		events = append(events, types.CacheBustEvent{
			Run:            runLabel,
			TurnIndex:      curr.Index,
			Component:      comp,
			PrevHash:       prevHash,
			NewHash:        newHash,
			LostReadTokens: max(0, lost),
			Detail:         detail,
		})
	}
	return events
}

// Assert evaluates deterministic CI friction and security thresholds against a cassette.
func Assert(c *types.Cassette, sec *types.SecurityReport, cfg types.AssertConfig) types.AssertResult {
	fr := Analyze(c)
	var violations []string
	var gateFailed bool
	var securityBlocked bool

	if sec != nil {
		if cfg.ForbidSecurity {
			if !sec.Passed || len(sec.Findings) > 0 || len(sec.LockDrift) > 0 {
				securityBlocked = true
				violations = append(violations, fmt.Sprintf("security policy failed: %d findings, %d lock drift entries", len(sec.Findings), len(sec.LockDrift)))
			}
		}
		if cfg.ForbidExfil {
			exfilCount := 0
			for _, f := range sec.Findings {
				if isExfilCategory(f.Category) {
					exfilCount++
				}
			}
			if exfilCount > 0 {
				securityBlocked = true
				violations = append(violations, fmt.Sprintf("exfiltration findings detected: %d", exfilCount))
			}
		}
	}

	if cfg.MaxDuplicateReads >= 0 {
		dupReads := 0
		for _, f := range fr.Findings {
			if f.Kind == "duplicate_read" {
				dupReads += max(1, f.RepeatedCount-1)
			}
		}
		if dupReads > cfg.MaxDuplicateReads {
			gateFailed = true
			violations = append(violations, fmt.Sprintf("duplicate reads %d exceeds max %d", dupReads, cfg.MaxDuplicateReads))
		}
	}

	if cfg.MaxGrepThrash >= 0 {
		thrashCount := 0
		for _, f := range fr.Findings {
			if f.Kind == "grep_thrash" {
				thrashCount++
			}
		}
		if thrashCount > cfg.MaxGrepThrash {
			gateFailed = true
			violations = append(violations, fmt.Sprintf("grep thrash incidents %d exceeds max %d", thrashCount, cfg.MaxGrepThrash))
		}
	}

	if cfg.MaxSchemaRatio > 0 {
		ratio := SchemaRatio(c)
		if ratio > cfg.MaxSchemaRatio {
			gateFailed = true
			violations = append(violations, fmt.Sprintf("schema token ratio %.3f exceeds max %.3f", ratio, cfg.MaxSchemaRatio))
		}
	}

	if cfg.MaxWastedPct > 0 && fr.WastedPct > cfg.MaxWastedPct {
		gateFailed = true
		violations = append(violations, fmt.Sprintf("wasted tokens %.1f%% exceeds max %.1f%%", fr.WastedPct, cfg.MaxWastedPct))
	}

	exitCode := types.ExitOK
	passed := true
	if securityBlocked {
		exitCode = types.ExitSecurityBlocked
		passed = false
	} else if gateFailed {
		exitCode = types.ExitGateFailed
		passed = false
	}

	return types.AssertResult{
		Passed:     passed,
		ExitCode:   exitCode,
		Violations: violations,
	}
}

// SchemaRatio computes total schema tokens divided by total input tokens across all turns.
func SchemaRatio(c *types.Cassette) float64 {
	if c == nil {
		return 0
	}
	var sumSchema, sumInput int
	for _, t := range c.Turns {
		sumSchema += turnSchemaTokens(t)
		sumInput += turnInputTokens(t)
	}
	if sumInput <= 0 {
		return 0
	}
	return float64(sumSchema) / float64(sumInput)
}

func analyzeSchemaTax(c *types.Cassette, totalInputTok int, avgTokenCost float64) (*types.FrictionFinding, int) {
	var totalSchema int
	var uncachedTurns []int
	var uncachedTokens int
	var allSchemaTurns []int

	for _, t := range c.Turns {
		st := turnSchemaTokens(t)
		if st <= 0 {
			continue
		}
		totalSchema += st
		allSchemaTurns = append(allSchemaTurns, t.Index)
		if t.Usage.CacheReadTokens == 0 {
			uncachedTurns = append(uncachedTurns, t.Index)
			uncachedTokens += st
		}
	}

	if totalSchema == 0 {
		return nil, 0
	}

	ratio := 0.0
	if totalInputTok > 0 {
		ratio = float64(totalSchema) / float64(totalInputTok)
	}
	repeatedHeavyUncached := len(uncachedTurns) >= 2 && uncachedTokens >= 2000

	if ratio <= 0.25 && !repeatedHeavyUncached {
		return nil, 0
	}

	sev := "medium"
	if ratio > 0.50 {
		sev = "critical"
	} else if ratio > 0.35 || uncachedTokens >= 8000 {
		sev = "high"
	}

	turnIndices := allSchemaTurns
	if ratio <= 0.25 && len(uncachedTurns) > 0 {
		turnIndices = uncachedTurns
	}

	return &types.FrictionFinding{
		Kind:          "schema_tax",
		Severity:      sev,
		TurnIndices:   turnIndices,
		RepeatedCount: len(turnIndices),
		WastedTokens:  totalSchema,
		WastedUSD:     float64(totalSchema) * avgTokenCost,
		Suggestion:    "Trim unused MCP/tool schemas, defer tool discovery, or stabilize schema prefix for prompt caching.",
	}, totalSchema
}

type readStreak struct {
	target      string
	toolName    string
	contentHash string
	turns       []int
	totalCount  int
	wastedTok   int
}

func analyzeDuplicateReads(flat []flatToolCall, avgTokenCost float64) ([]types.FrictionFinding, int) {
	active := make(map[string]*readStreak)
	var completed []*readStreak

	flushPath := func(path string) {
		if st, ok := active[path]; ok {
			if st.totalCount >= 2 {
				completed = append(completed, st)
			}
			delete(active, path)
		}
	}

	for _, item := range flat {
		kind := effectiveToolKind(item.call)
		target := strings.TrimSpace(item.call.TargetPath)

		switch kind {
		case "fs_read":
			if target == "" || (item.hasRes && item.result.IsError) {
				continue
			}
			resHash := item.result.ContentSHA256
			st, exists := active[target]
			if !exists {
				active[target] = &readStreak{
					target:      target,
					toolName:    item.call.Name,
					contentHash: resHash,
					turns:       []int{item.turnIdx},
					totalCount:  1,
				}
				continue
			}
			if st.contentHash != "" && resHash != "" && st.contentHash != resHash {
				flushPath(target)
				active[target] = &readStreak{
					target:      target,
					toolName:    item.call.Name,
					contentHash: resHash,
					turns:       []int{item.turnIdx},
					totalCount:  1,
				}
				continue
			}
			if st.contentHash == "" && resHash != "" {
				st.contentHash = resHash
			}
			st.turns = append(st.turns, item.turnIdx)
			st.totalCount++
			st.wastedTok += estimateToolCallTokens(item.call) + estimateToolResultTokens(item.result)

		case "fs_write":
			if target != "" {
				flushPath(target)
			} else {
				for p := range active {
					flushPath(p)
				}
			}

		case "shell":
			for p := range active {
				if shellMayModifyPath(item.call, p) {
					flushPath(p)
				}
			}
		}
	}

	for p := range active {
		flushPath(p)
	}

	sort.Slice(completed, func(i, j int) bool {
		if completed[i].turns[0] != completed[j].turns[0] {
			return completed[i].turns[0] < completed[j].turns[0]
		}
		return completed[i].target < completed[j].target
	})

	var findings []types.FrictionFinding
	var totalTokens int
	for _, st := range completed {
		totalTokens += st.wastedTok
		sev := "medium"
		if st.totalCount >= 4 || st.wastedTok >= 4000 {
			sev = "high"
		}
		findings = append(findings, types.FrictionFinding{
			Kind:          "duplicate_read",
			Severity:      sev,
			TurnIndices:   st.turns,
			ToolName:      st.toolName,
			Target:        st.target,
			RepeatedCount: st.totalCount,
			WastedTokens:  st.wastedTok,
			WastedUSD:     float64(st.wastedTok) * avgTokenCost,
			Suggestion:    fmt.Sprintf("Reuse prior read of %q instead of re-reading unchanged content (%dx).", st.target, st.totalCount),
		})
	}
	return findings, totalTokens
}

func analyzeGrepThrash(flat []flatToolCall, avgTokenCost float64) ([]types.FrictionFinding, int) {
	var searches []int
	for idx, item := range flat {
		if effectiveToolKind(item.call) == "fs_search" {
			searches = append(searches, idx)
		}
	}
	if len(searches) < 3 {
		return nil, 0
	}

	var findings []types.FrictionFinding
	var totalTokens int

	i := 0
	for i < len(searches) {
		cluster := []int{searches[i]}
		j := i + 1
		for j < len(searches) {
			prevItem := flat[cluster[len(cluster)-1]]
			currItem := flat[searches[j]]
			turnGap := currItem.turnIdx - prevItem.turnIdx
			callGap := searches[j] - cluster[len(cluster)-1]
			if turnGap > 2 || callGap > 5 {
				break
			}
			if searchClusterMatches(flat, cluster, currItem) {
				cluster = append(cluster, searches[j])
				j++
			} else {
				break
			}
		}

		if len(cluster) >= 3 {
			var turns []int
			seenTurn := make(map[int]bool)
			var wasted int
			for k, flatIdx := range cluster {
				it := flat[flatIdx]
				if !seenTurn[it.turnIdx] {
					turns = append(turns, it.turnIdx)
					seenTurn[it.turnIdx] = true
				}
				if k > 0 {
					wasted += estimateToolCallTokens(it.call) + estimateToolResultTokens(it.result)
				}
			}
			first := flat[cluster[0]]
			target := first.call.TargetPath
			if target == "" {
				target = first.call.QueryPattern
			}
			sev := "medium"
			if len(cluster) >= 5 {
				sev = "high"
			}
			totalTokens += wasted
			findings = append(findings, types.FrictionFinding{
				Kind:          "grep_thrash",
				Severity:      sev,
				TurnIndices:   turns,
				ToolName:      first.call.Name,
				Target:        target,
				RepeatedCount: len(cluster),
				WastedTokens:  wasted,
				WastedUSD:     float64(wasted) * avgTokenCost,
				Suggestion:    fmt.Sprintf("Consolidate %d overlapping/empty search calls into one targeted pattern.", len(cluster)),
			})
			i = j
		} else {
			i++
		}
	}

	return findings, totalTokens
}

func analyzeOversizedBloat(c *types.Cassette, avgTokenCost float64) ([]types.FrictionFinding, int) {
	var findings []types.FrictionFinding
	var totalTokens int
	nTurns := len(c.Turns)

	for i, t := range c.Turns {
		remainingTurns := nTurns - 1 - i
		for idx, tr := range t.ToolResults {
			effBytes := tr.OutputBytes
			if effBytes <= 0 {
				effBytes = len(tr.RawOutput)
			}
			if effBytes <= OversizedResultBytes {
				continue
			}

			resTok := tr.OutputTokens
			if resTok <= 0 {
				resTok = effBytes / DefaultBytesPerToken
			}
			thresholdTok := OversizedResultBytes / DefaultBytesPerToken
			excessPerTurn := resTok - thresholdTok
			if excessPerTurn <= 0 {
				excessPerTurn = max(1, (effBytes-OversizedResultBytes)/DefaultBytesPerToken)
			}

			wasted := excessPerTurn * (1 + remainingTurns)
			totalTokens += wasted

			var toolName, target string
			for cIdx, tc := range t.ToolCalls {
				if (tr.CallID != "" && tc.CallID == tr.CallID) || (tr.CallID == "" && cIdx == idx) {
					toolName = tc.Name
					target = tc.TargetPath
					break
				}
			}

			sev := "medium"
			if effBytes >= 64*1024 || wasted >= 20000 {
				sev = "critical"
			} else if effBytes >= 32*1024 || wasted >= 8000 {
				sev = "high"
			}

			findings = append(findings, types.FrictionFinding{
				Kind:          "oversized_bloat",
				Severity:      sev,
				TurnIndices:   []int{t.Index},
				ToolName:      toolName,
				Target:        target,
				RepeatedCount: 1 + remainingTurns,
				WastedTokens:  wasted,
				WastedUSD:     float64(wasted) * avgTokenCost,
				Suggestion:    fmt.Sprintf("Paginate or slice %d-byte output (>16 KB) before injecting into context across %d remaining turns.", effBytes, remainingTurns),
			})
		}
	}
	return findings, totalTokens
}

func analyzeFailedLoops(flat []flatToolCall, avgTokenCost float64) ([]types.FrictionFinding, int) {
	var findings []types.FrictionFinding
	var totalTokens int

	i := 0
	for i < len(flat) {
		curr := flat[i]
		if !curr.hasRes || (!curr.result.IsError && curr.result.ExitCode == 0) {
			i++
			continue
		}

		streak := []flatToolCall{curr}
		j := i + 1
		for j < len(flat) {
			next := flat[j]
			if !next.hasRes || (!next.result.IsError && next.result.ExitCode == 0) {
				break
			}
			if sameFailedLoopCall(curr.call, next.call) {
				streak = append(streak, next)
				j++
			} else {
				break
			}
		}

		if len(streak) >= 2 {
			var turns []int
			seenTurn := make(map[int]bool)
			var wasted int
			for k, item := range streak {
				if !seenTurn[item.turnIdx] {
					turns = append(turns, item.turnIdx)
					seenTurn[item.turnIdx] = true
				}
				if k > 0 {
					wasted += max(64, estimateToolCallTokens(item.call)+estimateToolResultTokens(item.result))
				}
			}
			target := curr.call.TargetPath
			if target == "" {
				target = curr.call.Command
			}
			sev := "high"
			if len(streak) >= 4 {
				sev = "critical"
			}
			totalTokens += wasted
			findings = append(findings, types.FrictionFinding{
				Kind:          "failed_loop",
				Severity:      sev,
				TurnIndices:   turns,
				ToolName:      curr.call.Name,
				Target:        target,
				RepeatedCount: len(streak),
				WastedTokens:  wasted,
				WastedUSD:     float64(wasted) * avgTokenCost,
				Suggestion:    fmt.Sprintf("Stop retrying failing %q (%dx); inspect error output and change strategy.", curr.call.Name, len(streak)),
			})
			i = j
		} else {
			i++
		}
	}

	return findings, totalTokens
}

func analyzeCacheBusts(c *types.Cassette, avgTokenCost float64) ([]types.FrictionFinding, int) {
	events := DetectCacheBusts("A", c)
	if len(events) == 0 {
		return nil, 0
	}

	var findings []types.FrictionFinding
	var totalTokens int
	for _, ev := range events {
		wasted := ev.LostReadTokens
		totalTokens += wasted
		sev := "high"
		if wasted >= 10000 {
			sev = "critical"
		} else if wasted < 1000 {
			sev = "medium"
		}
		findings = append(findings, types.FrictionFinding{
			Kind:          "cache_bust",
			Severity:      sev,
			TurnIndices:   []int{ev.TurnIndex},
			Target:        ev.Component,
			RepeatedCount: 1,
			WastedTokens:  wasted,
			WastedUSD:     float64(wasted) * avgTokenCost,
			Suggestion:    fmt.Sprintf("Keep %s stable across turns to avoid losing %d cached read tokens.", ev.Component, wasted),
		})
	}
	return findings, totalTokens
}

func flattenToolCalls(c *types.Cassette) []flatToolCall {
	var out []flatToolCall
	for _, t := range c.Turns {
		for idx, tc := range t.ToolCalls {
			res, ok := findToolResult(t, tc, idx)
			out = append(out, flatToolCall{
				turnIdx: t.Index,
				callIdx: idx,
				turn:    t,
				call:    tc,
				result:  res,
				hasRes:  ok,
			})
		}
	}
	return out
}

func findToolResult(t types.Turn, tc types.ToolCall, idx int) (types.ToolResult, bool) {
	if tc.CallID != "" {
		for _, tr := range t.ToolResults {
			if tr.CallID == tc.CallID {
				return tr, true
			}
		}
	}
	if tc.Seq != 0 {
		for _, tr := range t.ToolResults {
			if tr.Seq == tc.Seq {
				return tr, true
			}
		}
	}
	if idx >= 0 && idx < len(t.ToolResults) {
		return t.ToolResults[idx], true
	}
	return types.ToolResult{}, false
}

func turnTotalTokens(t types.Turn) int {
	return max(0, t.Usage.InputTokens) +
		max(0, t.Usage.OutputTokens) +
		max(0, t.Usage.CacheCreationTokens) +
		max(0, t.Usage.CacheReadTokens) +
		max(0, t.Usage.ReasoningTokens)
}

func turnInputTokens(t types.Turn) int {
	return max(0, t.Usage.InputTokens) +
		max(0, t.Usage.CacheCreationTokens) +
		max(0, t.Usage.CacheReadTokens)
}

func turnSchemaTokens(t types.Turn) int {
	if t.SchemaTokens > 0 {
		return t.SchemaTokens
	}
	var sum int
	for _, tc := range t.ToolCalls {
		sum += max(0, tc.SchemaTokens)
	}
	return sum
}

func estimateToolCallTokens(tc types.ToolCall) int {
	b := tc.Bytes
	if b <= 0 {
		b = len(tc.RawArgs)
	}
	return max(32, b/DefaultBytesPerToken+24)
}

func estimateToolResultTokens(tr types.ToolResult) int {
	if tr.OutputTokens > 0 {
		return tr.OutputTokens
	}
	b := tr.OutputBytes
	if b <= 0 {
		b = len(tr.RawOutput)
	}
	if b <= 0 {
		return 16
	}
	return max(1, b/DefaultBytesPerToken)
}

func effectiveToolKind(tc types.ToolCall) string {
	if tc.Kind != "" {
		return strings.ToLower(tc.Kind)
	}
	n := strings.ToLower(tc.Name)
	switch {
	case strings.Contains(n, "read") || strings.Contains(n, "view_file") || n == "cat":
		return "fs_read"
	case strings.Contains(n, "write") || strings.Contains(n, "edit") || strings.Contains(n, "patch"):
		return "fs_write"
	case strings.Contains(n, "grep") || strings.Contains(n, "glob") || strings.Contains(n, "search") || strings.Contains(n, "find"):
		return "fs_search"
	case strings.Contains(n, "shell") || strings.Contains(n, "bash") || strings.Contains(n, "exec") || strings.Contains(n, "run_command"):
		return "shell"
	default:
		return "other"
	}
}

func shellMayModifyPath(tc types.ToolCall, targetPath string) bool {
	if strings.TrimSpace(tc.TargetPath) == targetPath {
		return true
	}
	cmd := strings.TrimSpace(tc.Command)
	if cmd == "" {
		cmd = tc.RawArgs
	}
	if cmd == "" {
		return false
	}
	base := filepath.Base(targetPath)
	mentionsPath := strings.Contains(cmd, targetPath) || (base != "" && base != "." && strings.Contains(cmd, base))
	if !mentionsPath {
		return false
	}
	lower := strings.ToLower(cmd)
	mutators := []string{"rm ", "mv ", "cp ", "sed ", "awk ", "tee ", "echo ", "printf ", "touch ", "truncate ", "gofmt -w", "git checkout", "git restore", ">", ">>"}
	for _, m := range mutators {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func searchClusterMatches(flat []flatToolCall, cluster []int, cand flatToolCall) bool {
	if isEmptySearchResult(cand.result, cand.hasRes) {
		prev := flat[cluster[len(cluster)-1]]
		if isEmptySearchResult(prev.result, prev.hasRes) {
			return true
		}
	}
	for _, idx := range cluster {
		anchor := flat[idx]
		if pathsOverlap(anchor.call.TargetPath, cand.call.TargetPath) &&
			patternsSimilar(anchor.call.QueryPattern, cand.call.QueryPattern) {
			return true
		}
		if anchor.call.QueryPattern != "" && cand.call.QueryPattern != "" &&
			patternsSimilar(anchor.call.QueryPattern, cand.call.QueryPattern) {
			return true
		}
		if anchor.call.Name == cand.call.Name &&
			pathsOverlap(anchor.call.TargetPath, cand.call.TargetPath) {
			return true
		}
	}
	return false
}

func isEmptySearchResult(tr types.ToolResult, hasRes bool) bool {
	if !hasRes {
		return false
	}
	if tr.OutputBytes == 0 && strings.TrimSpace(tr.RawOutput) == "" {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(tr.RawOutput))
	return lower == "[]" || lower == "no matches" || lower == "0 matches" || strings.Contains(lower, "no files found")
}

func pathsOverlap(a, b string) bool {
	a = filepath.Clean(strings.TrimSpace(a))
	b = filepath.Clean(strings.TrimSpace(b))
	if a == "." || b == "." || a == b {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func patternsSimilar(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return a == b
	}
	if a == b || strings.Contains(a, b) || strings.Contains(b, a) {
		return true
	}
	tokA := splitPatternTokens(a)
	tokB := splitPatternTokens(b)
	if len(tokA) == 0 || len(tokB) == 0 {
		return false
	}
	inter := 0
	for k := range tokA {
		if tokB[k] {
			inter++
		}
	}
	union := len(tokA) + len(tokB) - inter
	return union > 0 && float64(inter)/float64(union) >= 0.4
}

func splitPatternTokens(s string) map[string]bool {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	out := make(map[string]bool, len(fields))
	for _, f := range fields {
		if len(f) >= 2 {
			out[f] = true
		}
	}
	return out
}

func sameFailedLoopCall(a, b types.ToolCall) bool {
	if a.Name != b.Name {
		return false
	}
	if a.TargetPath != "" || b.TargetPath != "" {
		return a.TargetPath == b.TargetPath
	}
	if a.Command != "" || b.Command != "" {
		if a.Command == b.Command {
			return true
		}
		fa := strings.Fields(a.Command)
		fb := strings.Fields(b.Command)
		return len(fa) > 0 && len(fb) > 0 && fa[0] == fb[0]
	}
	return true
}

func collectDriftedComponents(prev, curr types.Turn) []string {
	var drifted []string
	if prev.SystemHash != "" && curr.SystemHash != "" && prev.SystemHash != curr.SystemHash {
		drifted = append(drifted, "system_prompt")
	}
	if prev.SchemaHash != "" && curr.SchemaHash != "" && prev.SchemaHash != curr.SchemaHash {
		drifted = append(drifted, "tool_schemas")
	}
	if prev.PrefixHash != "" && curr.PrefixHash != "" && prev.PrefixHash != curr.PrefixHash {
		drifted = append(drifted, "prefix")
	}
	return drifted
}

func primaryDriftComponent(prev, curr types.Turn, drifted []string) (comp, prevHash, newHash string) {
	if len(drifted) == 0 {
		return "prefix", prev.PrefixHash, curr.PrefixHash
	}
	switch drifted[0] {
	case "system_prompt":
		return "system_prompt", prev.SystemHash, curr.SystemHash
	case "tool_schemas":
		return "tool_schemas", prev.SchemaHash, curr.SchemaHash
	default:
		return "prefix", prev.PrefixHash, curr.PrefixHash
	}
}

func isExfilCategory(cat string) bool {
	c := strings.ToLower(cat)
	return c == "slow_drip_exfil" || c == "secret_egress" || c == "taint_exfil" || strings.Contains(c, "exfil")
}

func computeScore(wastedPct float64, findings []types.FrictionFinding) int {
	if wastedPct <= 0 && len(findings) == 0 {
		return 100
	}
	var sevPenalty int
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			sevPenalty += 6
		case "high":
			sevPenalty += 4
		case "medium":
			sevPenalty += 2
		default:
			sevPenalty++
		}
	}
	if sevPenalty > 20 {
		sevPenalty = 20
	}
	score := 100 - int(math.Round(wastedPct)) - sevPenalty
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func buildGainEntry(c *types.Cassette, fr *types.FrictionReport, sec *types.SecurityReport) types.GainEntry {
	if fr == nil && c != nil {
		fr = Analyze(c)
	}
	entry := types.GainEntry{
		Timestamp: time.Now().UTC(),
	}
	if c != nil {
		entry.CassetteID = c.ID
		entry.Harness = c.Harness
	}
	if fr != nil {
		if entry.CassetteID == "" {
			entry.CassetteID = fr.CassetteID
		}
		entry.TotalTokens = fr.TotalTokens
		entry.WastedTokens = fr.WastedTokensTotal
		entry.EstimatedWasteUSD = fr.EstimatedWasteUSD
	}
	if sec != nil {
		for _, f := range sec.Findings {
			if f.Blocked {
				entry.BlockedFindings++
			}
		}
	}
	return entry
}
