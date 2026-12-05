package report

import (
	"fmt"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// RenderFrictionSVG renders a dark-theme GitHub-README-ready SVG card visualizing
// turn-by-turn token burn, cache busts, and Tokenflation waste categories.
func RenderFrictionSVG(b *types.AuditBundle) string {
	const width = 880

	title := "WireVCR Tokenflation & Friction"
	sub := "No session data"
	score := 100
	wastedPct := 0.0
	totalTokens := 0
	wastedTokens := 0
	var turns []types.Turn
	var buckets []frictionBucket

	if b != nil {
		if b.Cassette != nil {
			c := b.Cassette
			title = fmt.Sprintf("WireVCR Tokenflation — %s", fallbackStr(c.ID, "session"))
			sub = fmt.Sprintf("harness=%s | model=%s | turns=%d | cost=%s",
				fallbackStr(c.Harness, "-"), fallbackStr(c.Model, "-"),
				maxInt(c.Summary.TurnCount, len(c.Turns)), formatUSD(c.Summary.EstimatedCostUSD))
			turns = c.Turns
			totalTokens = totalCassetteTokens(c)
		}
		if b.Friction != nil {
			score = b.Friction.Score
			wastedPct = b.Friction.WastedPct
			wastedTokens = b.Friction.WastedTokensTotal
			if b.Friction.TotalTokens > 0 {
				totalTokens = b.Friction.TotalTokens
			}
			buckets = frictionBuckets(b.Friction)
		}
	}
	if len(buckets) == 0 {
		buckets = frictionBuckets(&types.FrictionReport{})
	}

	scoreColor := "#3fb950"
	if score < 50 {
		scoreColor = "#f85149"
	} else if score < 80 {
		scoreColor = "#d29922"
	}

	const chartTop = 108
	const chartHeight = 130
	const bucketsTop = 286
	const bucketRowH = 28
	height := bucketsTop + len(buckets)*bucketRowH + 36

	var out strings.Builder
	fmt.Fprintf(&out, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">`+"\n",
		width, height, width, height, xmlEscape(title))
	out.WriteString(`<defs><style>
.bg{fill:#0d1117;stroke:#30363d;stroke-width:1.5}
.panel{fill:#161b22;stroke:#30363d;stroke-width:1}
.title{fill:#e6edf3;font:700 18px ui-sans-serif,system-ui,-apple-system,sans-serif}
.sub{fill:#8b949e;font:400 12px ui-monospace,SFMono-Regular,Menlo,monospace}
.sec{fill:#58a6ff;font:700 12px ui-sans-serif,system-ui,sans-serif;letter-spacing:.6px}
.lbl{fill:#c9d1d9;font:500 12px ui-sans-serif,system-ui,sans-serif}
.val{fill:#e6edf3;font:600 12px ui-monospace,SFMono-Regular,Menlo,monospace}
.tiny{fill:#8b949e;font:400 10px ui-monospace,SFMono-Regular,Menlo,monospace}
</style></defs>` + "\n")

	fmt.Fprintf(&out, `<rect class="bg" x="1" y="1" width="%d" height="%d" rx="12"/>`+"\n", width-2, height-2)
	fmt.Fprintf(&out, `<text class="title" x="24" y="36">%s</text>`+"\n", xmlEscape(truncateText(title, 58)))
	fmt.Fprintf(&out, `<text class="sub" x="24" y="56">%s</text>`+"\n", xmlEscape(truncateText(sub, 86)))

	// Score & Waste Badges
	fmt.Fprintf(&out, `<rect x="650" y="18" width="96" height="44" rx="8" fill="#161b22" stroke="%s" stroke-width="1.5"/>`+"\n", scoreColor)
	fmt.Fprintf(&out, `<text class="tiny" x="698" y="34" text-anchor="middle">EFFICIENCY</text>`+"\n")
	fmt.Fprintf(&out, `<text x="698" y="53" text-anchor="middle" fill="%s" font-family="ui-monospace,monospace" font-size="16" font-weight="700">%d/100</text>`+"\n", scoreColor, score)

	fmt.Fprintf(&out, `<rect class="panel" x="756" y="18" width="102" height="44" rx="8"/>`+"\n")
	fmt.Fprintf(&out, `<text class="tiny" x="807" y="34" text-anchor="middle">WASTE</text>`+"\n")
	fmt.Fprintf(&out, `<text class="val" x="807" y="53" text-anchor="middle">%.1f%%</text>`+"\n", wastedPct)

	// Turn-by-Turn Token Burn Chart
	fmt.Fprintf(&out, `<text class="sec" x="24" y="88">TURN-BY-TURN TOKEN BURN (%s TOTAL | %s WASTED)</text>`+"\n",
		xmlEscape(formatInt(totalTokens)), xmlEscape(formatInt(wastedTokens)))
	fmt.Fprintf(&out, `<rect class="panel" x="24" y="%d" width="832" height="%d" rx="8"/>`+"\n", chartTop-12, chartHeight+26)

	if len(turns) == 0 {
		fmt.Fprintf(&out, `<text class="sub" x="440" y="%d" text-anchor="middle">No turn telemetry recorded</text>`+"\n", chartTop+chartHeight/2)
	} else {
		maxTurnTok := 1
		for _, t := range turns {
			tok := t.Usage.InputTokens + t.Usage.OutputTokens + t.Usage.CacheCreationTokens + t.Usage.CacheReadTokens + t.Usage.ReasoningTokens
			if tok > maxTurnTok {
				maxTurnTok = tok
			}
		}
		displayTurns := turns
		if len(displayTurns) > 36 {
			displayTurns = displayTurns[:36]
		}
		plotW := 804
		slotW := plotW / len(displayTurns)
		if slotW < 6 {
			slotW = 6
		}
		barW := slotW - 4
		if barW < 3 {
			barW = 3
		}
		if barW > 28 {
			barW = 28
		}
		baseY := chartTop + chartHeight - 8

		for i, t := range displayTurns {
			tok := t.Usage.InputTokens + t.Usage.OutputTokens + t.Usage.CacheCreationTokens + t.Usage.CacheReadTokens + t.Usage.ReasoningTokens
			barH := (tok * (chartHeight - 24)) / maxTurnTok
			if tok > 0 && barH < 4 {
				barH = 4
			}
			x := 38 + i*slotW
			y := baseY - barH
			isBust := strings.EqualFold(t.CacheStatus, "bust") || t.CacheBustReason != ""
			fill := "#58a6ff"
			if isBust {
				fill = "#f85149"
			} else if strings.EqualFold(t.CacheStatus, "hit") {
				fill = "#3fb950"
			}
			fmt.Fprintf(&out, `<rect x="%d" y="%d" width="%d" height="%d" rx="2" fill="%s"/>`+"\n", x, y, barW, barH, fill)
			if isBust {
				fmt.Fprintf(&out, `<text x="%d" y="%d" text-anchor="middle" fill="#ff7b72" font-family="ui-monospace,monospace" font-size="10" font-weight="700">!</text>`+"\n",
					x+barW/2, maxInt(chartTop+4, y-3))
			}
			if len(displayTurns) <= 18 || i%2 == 0 {
				fmt.Fprintf(&out, `<text class="tiny" x="%d" y="%d" text-anchor="middle">T%d</text>`+"\n", x+barW/2, baseY+12, t.Index)
			}
		}
	}

	// Waste Categories Horizontal Bars
	fmt.Fprintf(&out, `<text class="sec" x="24" y="%d">WASTE CATEGORIES</text>`+"\n", bucketsTop-10)
	maxBucket := 1
	for _, bk := range buckets {
		if bk.Tokens > maxBucket {
			maxBucket = bk.Tokens
		}
	}
	for i, bk := range buckets {
		y := bucketsTop + i*bucketRowH
		barW := (bk.Tokens * 490) / maxBucket
		if bk.Tokens > 0 && barW < 4 {
			barW = 4
		}
		pct := 0.0
		if wastedTokens > 0 {
			pct = float64(bk.Tokens) * 100.0 / float64(wastedTokens)
		}
		fmt.Fprintf(&out, `<text class="lbl" x="24" y="%d">%s</text>`+"\n", y+15, xmlEscape(bk.Label))
		fmt.Fprintf(&out, `<rect x="160" y="%d" width="490" height="16" rx="4" fill="#161b22" stroke="#30363d" stroke-width="1"/>`+"\n", y+3)
		if barW > 0 {
			fmt.Fprintf(&out, `<rect x="160" y="%d" width="%d" height="16" rx="4" fill="%s"/>`+"\n", y+3, barW, bk.Color)
		}
		fmt.Fprintf(&out, `<text class="val" x="856" y="%d" text-anchor="end">%s tok (%.1f%%)</text>`+"\n",
			y+15, xmlEscape(formatInt(bk.Tokens)), pct)
	}

	out.WriteString(`</svg>` + "\n")
	return out.String()
}

// RenderDiffSVG renders a dark-theme GitHub-README-ready SVG card visualizing
// Needleman-Wunsch alignment steps, divergence points, cache busts, and token deltas.
func RenderDiffSVG(d *types.TrajectoryDiff) string {
	const width = 880

	title := "WireVCR Trajectory Diff"
	sub := "No trajectory diff available"
	gateLabel := "N/A"
	gateColor := "#8b949e"
	simPct := 0.0
	var steps []types.AlignedStep
	firstDiv := -1

	if d != nil {
		title = fmt.Sprintf("WireVCR Diff — %s vs %s", fallbackStr(d.CassetteA, "A"), fallbackStr(d.CassetteB, "B"))
		sub = fmt.Sprintf("tokens: %s -> %s (%+d / %+.1f%%) | cost: %s -> %s (%s) | cache busts: %d",
			formatInt(d.TokensA), formatInt(d.TokensB), d.TokenDelta, d.TokenDeltaPct,
			formatUSD(d.CostAUSD), formatUSD(d.CostBUSD), formatSignedUSD(d.CostDeltaUSD), len(d.CacheBusts))
		if d.GatePassed {
			gateLabel = "PASS"
			gateColor = "#3fb950"
		} else {
			gateLabel = "FAIL"
			gateColor = "#f85149"
		}
		simPct = d.SimilarityScore * 100.0
		steps = d.AlignedSteps
		firstDiv = d.FirstDivergenceIdx
	}

	displaySteps := steps
	if len(displaySteps) > 16 {
		displaySteps = displaySteps[:16]
	}

	const rowsTop = 122
	const rowH = 28
	rowCount := len(displaySteps)
	if rowCount == 0 {
		rowCount = 1
	}
	height := rowsTop + rowCount*rowH + 34

	var out strings.Builder
	fmt.Fprintf(&out, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">`+"\n",
		width, height, width, height, xmlEscape(title))
	out.WriteString(`<defs><style>
.bg{fill:#0d1117;stroke:#30363d;stroke-width:1.5}
.panel{fill:#161b22;stroke:#30363d;stroke-width:1}
.title{fill:#e6edf3;font:700 18px ui-sans-serif,system-ui,-apple-system,sans-serif}
.sub{fill:#8b949e;font:400 12px ui-monospace,SFMono-Regular,Menlo,monospace}
.sec{fill:#58a6ff;font:700 12px ui-sans-serif,system-ui,sans-serif;letter-spacing:.6px}
.lbl{fill:#c9d1d9;font:500 11px ui-monospace,SFMono-Regular,Menlo,monospace}
.tiny{fill:#8b949e;font:400 10px ui-monospace,SFMono-Regular,Menlo,monospace}
</style></defs>` + "\n")

	fmt.Fprintf(&out, `<rect class="bg" x="1" y="1" width="%d" height="%d" rx="12"/>`+"\n", width-2, height-2)
	fmt.Fprintf(&out, `<text class="title" x="24" y="36">%s</text>`+"\n", xmlEscape(truncateText(title, 58)))
	fmt.Fprintf(&out, `<text class="sub" x="24" y="56">%s</text>`+"\n", xmlEscape(truncateText(sub, 90)))

	// Gate & Similarity Badges
	fmt.Fprintf(&out, `<rect x="650" y="18" width="96" height="44" rx="8" fill="#161b22" stroke="%s" stroke-width="1.5"/>`+"\n", gateColor)
	fmt.Fprintf(&out, `<text class="tiny" x="698" y="34" text-anchor="middle">GATE</text>`+"\n")
	fmt.Fprintf(&out, `<text x="698" y="53" text-anchor="middle" fill="%s" font-family="ui-monospace,monospace" font-size="15" font-weight="700">%s</text>`+"\n", gateColor, gateLabel)

	fmt.Fprintf(&out, `<rect class="panel" x="756" y="18" width="102" height="44" rx="8"/>`+"\n")
	fmt.Fprintf(&out, `<text class="tiny" x="807" y="34" text-anchor="middle">SIMILARITY</text>`+"\n")
	fmt.Fprintf(&out, `<text x="807" y="53" text-anchor="middle" fill="#e6edf3" font-family="ui-monospace,monospace" font-size="15" font-weight="700">%.1f%%</text>`+"\n", simPct)

	divTxt := "none"
	if firstDiv >= 0 {
		divTxt = fmt.Sprintf("#%d", firstDiv)
	}
	fmt.Fprintf(&out, `<text class="sec" x="24" y="96">NEEDLEMAN-WUNSCH STEP ALIGNMENT (FIRST DIVERGENCE: %s)</text>`+"\n", xmlEscape(divTxt))

	if len(displaySteps) == 0 {
		fmt.Fprintf(&out, `<rect class="panel" x="24" y="%d" width="832" height="26" rx="6"/>`+"\n", rowsTop)
		fmt.Fprintf(&out, `<text class="sub" x="440" y="%d" text-anchor="middle">No aligned steps</text>`+"\n", rowsTop+17)
	} else {
		for i, st := range displaySteps {
			y := rowsTop + i*rowH
			kindColor := "#3fb950"
			switch st.Kind {
			case "drift", "substitute":
				kindColor = "#d29922"
			case "insert_a", "insert_b":
				kindColor = "#f85149"
			}
			rowBorder := "#30363d"
			if firstDiv >= 0 && st.AlignIndex == firstDiv {
				rowBorder = "#f85149"
			}
			fmt.Fprintf(&out, `<rect x="24" y="%d" width="832" height="22" rx="5" fill="#161b22" stroke="%s" stroke-width="1"/>`+"\n", y, rowBorder)
			fmt.Fprintf(&out, `<rect x="24" y="%d" width="96" height="22" rx="5" fill="%s" fill-opacity="0.20"/>`+"\n", y, kindColor)
			fmt.Fprintf(&out, `<text x="72" y="%d" text-anchor="middle" fill="%s" font-family="ui-monospace,monospace" font-size="10" font-weight="700">#%d %s</text>`+"\n",
				y+14, kindColor, st.AlignIndex, xmlEscape(strings.ToUpper(st.Kind)))

			left := truncateText(formatSideStep(st.TurnA, st.ToolA, st.TargetA), 38)
			right := truncateText(formatSideStep(st.TurnB, st.ToolB, st.TargetB), 38)
			fmt.Fprintf(&out, `<text class="lbl" x="132" y="%d">%s</text>`+"\n", y+15, xmlEscape(left))
			fmt.Fprintf(&out, `<text class="tiny" x="466" y="%d" text-anchor="middle">-&gt;</text>`+"\n", y+15)
			fmt.Fprintf(&out, `<text class="lbl" x="490" y="%d">%s</text>`+"\n", y+15, xmlEscape(right))
			fmt.Fprintf(&out, `<text class="tiny" x="846" y="%d" text-anchor="end">%.0f%%</text>`+"\n", y+15, st.Similarity*100.0)
		}
	}

	out.WriteString(`</svg>` + "\n")
	return out.String()
}

func xmlEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		// Strip invalid XML 1.0 control characters.
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			continue
		}
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
