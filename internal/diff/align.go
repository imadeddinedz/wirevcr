// Package diff implements Needleman-Wunsch global trajectory alignment,
// JSON argument delta extraction, prompt-cache bust detection, and CI diff gates.
package diff

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

const (
	scoreExactMatch = 4
	scoreArgDrift   = 1
	scoreTargetDiff = 0
	scoreSubstitute = -2
	scoreGap        = -2
)

type flatStep struct {
	stepIdx    int
	turnIdx    int
	isTurnOnly bool
	call       types.ToolCall
	turn       types.Turn
}

// DetectCacheBusts scans consecutive turns in a cassette for prompt-cache invalidation events.
func DetectCacheBusts(runLabel string, c *types.Cassette) []types.CacheBustEvent {
	return friction.DetectCacheBusts(runLabel, c)
}

// Compute performs Needleman-Wunsch global alignment and friction/gate comparison between two cassettes.
func Compute(a, b *types.Cassette, opts types.DiffOptions) (*types.TrajectoryDiff, error) {
	if a == nil || b == nil {
		return nil, errors.New("diff: both cassettes must be non-nil")
	}

	seqA := extractSteps(a)
	seqB := extractSteps(b)
	aligned := alignSequences(seqA, seqB)

	frA := friction.Analyze(a)
	frB := friction.Analyze(b)

	diff := &types.TrajectoryDiff{
		CassetteA:          a.ID,
		CassetteB:          b.ID,
		StepsA:             len(seqA),
		StepsB:             len(seqB),
		FirstDivergenceIdx: -1,
		AlignedSteps:       aligned,
		TokensA:            frA.TotalTokens,
		TokensB:            frB.TotalTokens,
		TokenDelta:         frB.TotalTokens - frA.TotalTokens,
		CostAUSD:           frA.TotalCostUSD,
		CostBUSD:           frB.TotalCostUSD,
		CostDeltaUSD:       frB.TotalCostUSD - frA.TotalCostUSD,
		LatencyDeltaMs:     totalLatencyMs(b) - totalLatencyMs(a),
		FrictionA:          frA,
		FrictionB:          frB,
		FrictionDelta: types.FrictionDelta{
			WastedTokensDelta: frB.WastedTokensTotal - frA.WastedTokensTotal,
			WastedPctDelta:    frB.WastedPct - frA.WastedPct,
			ScoreDelta:        frB.Score - frA.Score,
		},
		GatePassed: true,
	}

	if diff.TokensA > 0 {
		diff.TokenDeltaPct = (float64(diff.TokenDelta) / float64(diff.TokensA)) * 100.0
	} else if diff.TokensB > 0 {
		diff.TokenDeltaPct = 100.0
	}

	var sumSim float64
	for _, st := range aligned {
		sumSim += st.Similarity
		switch st.Kind {
		case "match":
			diff.MatchCount++
		case "drift":
			diff.DriftCount++
		}
		if st.Kind != "match" && diff.FirstDivergenceIdx == -1 {
			diff.FirstDivergenceIdx = st.AlignIndex
		}
	}

	if len(aligned) == 0 {
		diff.SimilarityScore = 1.0
	} else {
		diff.SimilarityScore = sumSim / float64(len(aligned))
	}

	diff.InsertedLoopCount = countInsertedLoops(aligned)

	bustsA := DetectCacheBusts("A", a)
	bustsB := DetectCacheBusts("B", b)
	diff.CacheBusts = append(diff.CacheBusts, bustsA...)
	diff.CacheBusts = append(diff.CacheBusts, bustsB...)

	evaluateGates(diff, opts, len(bustsB))
	return diff, nil
}

func extractSteps(c *types.Cassette) []flatStep {
	var steps []flatStep
	for _, t := range c.Turns {
		if len(t.ToolCalls) == 0 {
			steps = append(steps, flatStep{
				stepIdx:    len(steps),
				turnIdx:    t.Index,
				isTurnOnly: true,
				turn:       t,
				call: types.ToolCall{
					Name:       "(turn)",
					Kind:       "turn",
					TargetPath: t.Model,
				},
			})
			continue
		}
		for _, tc := range t.ToolCalls {
			steps = append(steps, flatStep{
				stepIdx: len(steps),
				turnIdx: t.Index,
				turn:    t,
				call:    tc,
			})
		}
	}
	return steps
}

func alignSequences(seqA, seqB []flatStep) []types.AlignedStep {
	n := len(seqA)
	m := len(seqB)

	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := 1; i <= n; i++ {
		dp[i][0] = i * scoreGap
	}
	for j := 1; j <= m; j++ {
		dp[0][j] = j * scoreGap
	}

	for i := 1; i <= n; i++ {
		for j := 1; j <= m; j++ {
			diag := dp[i-1][j-1] + pairScore(seqA[i-1], seqB[j-1])
			up := dp[i-1][j] + scoreGap
			left := dp[i][j-1] + scoreGap

			best := diag
			if up > best {
				best = up
			}
			if left > best {
				best = left
			}
			dp[i][j] = best
		}
	}

	// Deterministic traceback preferring diag -> up (insert_a) -> left (insert_b).
	var rev []types.AlignedStep
	i, j := n, m
	for i > 0 || j > 0 {
		if i > 0 && j > 0 && dp[i][j] == dp[i-1][j-1]+pairScore(seqA[i-1], seqB[j-1]) {
			rev = append(rev, buildPairedStep(seqA[i-1], seqB[j-1]))
			i--
			j--
		} else if i > 0 && dp[i][j] == dp[i-1][j]+scoreGap {
			rev = append(rev, buildInsertAStep(seqA[i-1]))
			i--
		} else {
			rev = append(rev, buildInsertBStep(seqB[j-1]))
			j--
		}
	}

	aligned := make([]types.AlignedStep, len(rev))
	for k := range rev {
		step := rev[len(rev)-1-k]
		step.AlignIndex = k
		aligned[k] = step
	}
	return aligned
}

func pairScore(a, b flatStep) int {
	if a.isTurnOnly || b.isTurnOnly {
		if a.isTurnOnly && b.isTurnOnly {
			if a.turn.Model == b.turn.Model && a.turn.TextPreview == b.turn.TextPreview {
				return scoreExactMatch
			}
			return scoreArgDrift
		}
		return scoreSubstitute
	}

	if a.call.Name != b.call.Name {
		return scoreSubstitute
	}
	if a.call.TargetPath != b.call.TargetPath {
		return scoreTargetDiff
	}
	if argsEqual(a.call, b.call) {
		return scoreExactMatch
	}
	return scoreArgDrift
}

func argsEqual(a, b types.ToolCall) bool {
	if a.CanonicalArgsHash != "" && b.CanonicalArgsHash != "" {
		return a.CanonicalArgsHash == b.CanonicalArgsHash
	}
	deltas := computeArgDeltas(a.RawArgs, b.RawArgs)
	return len(deltas) == 0 && strings.TrimSpace(a.RawArgs) == strings.TrimSpace(b.RawArgs)
}

func buildPairedStep(a, b flatStep) types.AlignedStep {
	score := pairScore(a, b)
	step := types.AlignedStep{
		IndexA:  a.stepIdx,
		IndexB:  b.stepIdx,
		TurnA:   a.turnIdx,
		TurnB:   b.turnIdx,
		ToolA:   a.call.Name,
		ToolB:   b.call.Name,
		TargetA: a.call.TargetPath,
		TargetB: b.call.TargetPath,
	}

	if a.isTurnOnly && b.isTurnOnly {
		if score == scoreExactMatch {
			step.Kind = "match"
			step.Similarity = 1.0
			step.Severity = "info"
		} else {
			step.Kind = "drift"
			step.Similarity = 0.75
			step.Severity = "warn"
			step.Reason = "turn response drifted"
		}
		return step
	}

	switch score {
	case scoreExactMatch:
		step.Kind = "match"
		step.Similarity = 1.0
		step.Severity = "info"
	case scoreArgDrift:
		step.Kind = "drift"
		step.ArgDeltas = computeArgDeltas(a.call.RawArgs, b.call.RawArgs)
		step.Similarity = argDriftSimilarity(step.ArgDeltas)
		step.Severity = "warn"
		step.Reason = fmt.Sprintf("arguments drifted on %s", a.call.Name)
	case scoreTargetDiff:
		step.Kind = "drift"
		step.ArgDeltas = computeArgDeltas(a.call.RawArgs, b.call.RawArgs)
		step.Similarity = 0.4
		step.Severity = "warn"
		step.Reason = fmt.Sprintf("target changed on %s (%q -> %q)", a.call.Name, a.call.TargetPath, b.call.TargetPath)
	default:
		step.Kind = "substitute"
		step.Similarity = 0.0
		step.Severity = "critical"
		if a.call.Kind == b.call.Kind && a.call.Kind != "" && a.call.Kind != "shell" {
			step.Severity = "warn"
		}
		step.Reason = fmt.Sprintf("tool substituted (%s -> %s)", a.call.Name, b.call.Name)
	}
	return step
}

func buildInsertAStep(a flatStep) types.AlignedStep {
	return types.AlignedStep{
		Kind:       "insert_a",
		IndexA:     a.stepIdx,
		IndexB:     -1,
		TurnA:      a.turnIdx,
		TurnB:      -1,
		ToolA:      a.call.Name,
		TargetA:    a.call.TargetPath,
		Similarity: 0.0,
		Severity:   "warn",
		Reason:     fmt.Sprintf("baseline step %s absent in edited run", a.call.Name),
	}
}

func buildInsertBStep(b flatStep) types.AlignedStep {
	sev := "warn"
	if b.call.Kind == "shell" || b.call.Kind == "fs_write" || b.call.Kind == "http" {
		sev = "critical"
	}
	return types.AlignedStep{
		Kind:       "insert_b",
		IndexA:     -1,
		IndexB:     b.stepIdx,
		TurnA:      -1,
		TurnB:      b.turnIdx,
		ToolB:      b.call.Name,
		TargetB:    b.call.TargetPath,
		Similarity: 0.0,
		Severity:   sev,
		Reason:     fmt.Sprintf("extra step %s inserted in edited run", b.call.Name),
	}
}

func argDriftSimilarity(deltas []types.ArgDelta) float64 {
	if len(deltas) == 0 {
		return 0.95
	}
	sim := 0.95 - float64(len(deltas))*0.10
	if sim < 0.50 {
		return 0.50
	}
	return sim
}

func computeArgDeltas(rawA, rawB string) []types.ArgDelta {
	trimA := strings.TrimSpace(rawA)
	trimB := strings.TrimSpace(rawB)
	if trimA == "" && trimB == "" {
		return nil
	}

	var objA, objB map[string]any
	errA := json.Unmarshal([]byte(trimA), &objA)
	errB := json.Unmarshal([]byte(trimB), &objB)

	if errA == nil && errB == nil && objA != nil && objB != nil {
		keySet := make(map[string]bool, len(objA)+len(objB))
		for k := range objA {
			keySet[k] = true
		}
		for k := range objB {
			keySet[k] = true
		}
		keys := make([]string, 0, len(keySet))
		for k := range keySet {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		var deltas []types.ArgDelta
		for _, k := range keys {
			vA, okA := objA[k]
			vB, okB := objB[k]
			sA := formatArgValue(vA, okA)
			sB := formatArgValue(vB, okB)
			if okA != okB || sA != sB {
				deltas = append(deltas, types.ArgDelta{
					Key:  k,
					ValA: sA,
					ValB: sB,
				})
			}
		}
		return deltas
	}

	if trimA != trimB {
		return []types.ArgDelta{{
			Key:  "_raw",
			ValA: trimA,
			ValB: trimB,
		}}
	}
	return nil
}

func formatArgValue(v any, present bool) string {
	if !present {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func countInsertedLoops(aligned []types.AlignedStep) int {
	loops := 0
	runLen := 0
	for _, st := range aligned {
		if st.Kind == "insert_b" {
			runLen++
		} else {
			if runLen >= 2 {
				loops++
			}
			runLen = 0
		}
	}
	if runLen >= 2 {
		loops++
	}
	return loops
}

func totalLatencyMs(c *types.Cassette) int64 {
	var sum int64
	for _, t := range c.Turns {
		sum += t.LatencyMs
	}
	if sum == 0 && c.Summary.TotalLatencyMs > 0 {
		return c.Summary.TotalLatencyMs
	}
	return sum
}

func evaluateGates(diff *types.TrajectoryDiff, opts types.DiffOptions, bustsBCount int) {
	if opts.MaxTokenDeltaPct > 0 && diff.TokenDeltaPct > opts.MaxTokenDeltaPct {
		diff.GatePassed = false
		diff.GateViolations = append(diff.GateViolations,
			fmt.Sprintf("token delta %.1f%% exceeds max %.1f%%", diff.TokenDeltaPct, opts.MaxTokenDeltaPct))
	}
	if opts.MaxWasteDeltaPct > 0 && diff.FrictionDelta.WastedPctDelta > opts.MaxWasteDeltaPct {
		diff.GatePassed = false
		diff.GateViolations = append(diff.GateViolations,
			fmt.Sprintf("waste delta %.1f%% exceeds max %.1f%%", diff.FrictionDelta.WastedPctDelta, opts.MaxWasteDeltaPct))
	}
	if (opts.FailOnDivergence || opts.StrictOrder) && diff.FirstDivergenceIdx != -1 {
		diff.GatePassed = false
		diff.GateViolations = append(diff.GateViolations,
			fmt.Sprintf("trajectory diverged at align index %d", diff.FirstDivergenceIdx))
	}
	if opts.FailOnCacheBust && bustsBCount > 0 {
		diff.GatePassed = false
		diff.GateViolations = append(diff.GateViolations,
			fmt.Sprintf("detected %d prompt-cache bust event(s) in edited run", bustsBCount))
	}
}
