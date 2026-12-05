package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// RenderPortableHTML emits a zero-external-asset, self-contained HTML5 inspector
// with inline CSS, interactive turn filter JS, Tokenflation bars, CoW VFS diff
// viewer, and per-host DLP coverage matrix. All untrusted fields are XSS-escaped.
func RenderPortableHTML(b *types.AuditBundle, diffOpt *types.TrajectoryDiff) string {
	var out strings.Builder

	title := "WireVCR Portable Audit"
	if b != nil && b.Cassette != nil && strings.TrimSpace(b.Cassette.ID) != "" {
		title = "WireVCR Audit — " + b.Cassette.ID
	}

	out.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + html.EscapeString(title) + `</title>
<style>
:root {
  --bg: #0d1117;
  --panel: #161b22;
  --panel-alt: #1c222b;
  --border: #30363d;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #58a6ff;
  --green: #3fb950;
  --amber: #d29922;
  --orange: #f0883e;
  --red: #f85149;
  --purple: #bc8cff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
.container { max-width: 1180px; margin: 0 auto; }
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 20px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  margin-bottom: 18px;
}
h1 { font-size: 1.25rem; margin: 0; }
h2 { font-size: 1.05rem; margin: 0 0 12px 0; color: var(--accent); }
.meta { color: var(--muted); font-size: 0.85rem; }
.badges { display: flex; flex-wrap: wrap; gap: 8px; }
.badge {
  display: inline-block;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--panel-alt);
}
.badge.ok { color: var(--green); border-color: rgba(63,185,80,.45); }
.badge.warn { color: var(--amber); border-color: rgba(210,153,34,.45); }
.badge.bad { color: var(--red); border-color: rgba(248,81,73,.45); }
.badge.info { color: var(--accent); border-color: rgba(88,166,255,.45); }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  margin-bottom: 16px;
}
.kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.kpi-val { font-size: 1.35rem; font-weight: 700; margin-top: 4px; }
.stack-bar {
  display: flex;
  height: 18px;
  width: 100%;
  border-radius: 8px;
  overflow: hidden;
  background: var(--panel-alt);
  border: 1px solid var(--border);
  margin: 10px 0 14px 0;
}
.stack-seg { height: 100%; min-width: 2px; }
.legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.84rem; }
.legend-item { display: inline-flex; align-items: center; gap: 6px; }
.dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.82rem;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
input[type="search"] {
  flex: 1 1 240px;
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--text);
}
button.filter-btn {
  padding: 6px 11px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--panel-alt);
  color: var(--text);
  cursor: pointer;
  font-size: 0.82rem;
}
button.filter-btn.active {
  border-color: var(--accent);
  color: var(--accent);
}
.turn-card {
  border: 1px solid var(--border);
  background: var(--panel-alt);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 8px;
}
.turn-card.hidden { display: none; }
.turn-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-weight: 600;
  margin-bottom: 4px;
}
.patch-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px;
  overflow-x: auto;
  max-height: 360px;
}
.patch-add { color: var(--green); }
.patch-del { color: var(--red); }
.patch-hunk { color: var(--accent); }
.muted { color: var(--muted); }
</style>
</head>
<body>
<div class="container">
`)

	// Header
	out.WriteString(`<header><div>`)
	out.WriteString(`<h1>WireVCR Portable Session Inspector</h1>`)
	if b != nil && b.Cassette != nil {
		c := b.Cassette
		fmt.Fprintf(&out, `<div class="meta">Cassette: <code>%s</code> &middot; Harness: <code>%s</code> &middot; Provider: <code>%s</code> &middot; Model: <code>%s</code></div>`,
			html.EscapeString(fallbackStr(c.ID, "unnamed")),
			html.EscapeString(fallbackStr(c.Harness, "-")),
			html.EscapeString(fallbackStr(c.Provider, "-")),
			html.EscapeString(fallbackStr(c.Model, "-")))
	} else {
		out.WriteString(`<div class="meta">No cassette loaded</div>`)
	}
	out.WriteString(`</div><div class="badges">`)
	if b != nil && b.Friction != nil {
		cls := "ok"
		if b.Friction.Score < 50 {
			cls = "bad"
		} else if b.Friction.Score < 80 {
			cls = "warn"
		}
		fmt.Fprintf(&out, `<span class="badge %s">Efficiency %d/100</span>`, cls, b.Friction.Score)
	}
	if b != nil && b.Security != nil {
		cls := "ok"
		status := "SECURITY PASS"
		if !b.Security.Passed {
			cls = "bad"
			status = "SECURITY FAIL"
		}
		fmt.Fprintf(&out, `<span class="badge %s">%s (Risk %d/100)</span>`, cls, status, b.Security.RiskScore)
	}
	if diffOpt != nil {
		cls := "ok"
		g := "DIFF GATE PASS"
		if !diffOpt.GatePassed {
			cls = "bad"
			g = "DIFF GATE FAIL"
		}
		fmt.Fprintf(&out, `<span class="badge %s">%s</span>`, cls, g)
	}
	out.WriteString(`</div></header>`)

	// KPI Grid
	if b != nil && b.Cassette != nil {
		sum := b.Cassette.Summary
		totalTok := totalCassetteTokens(b.Cassette)
		out.WriteString(`<div class="grid">`)
		writeHTMLKPI(&out, "Turns / Tool Calls", fmt.Sprintf("%d / %d", maxInt(sum.TurnCount, len(b.Cassette.Turns)), sum.ToolCallCount))
		writeHTMLKPI(&out, "Total Tokens", formatInt(totalTok))
		writeHTMLKPI(&out, "Estimated Cost", formatUSD(sum.EstimatedCostUSD))
		writeHTMLKPI(&out, "Cache Busts / Errors", fmt.Sprintf("%d / %d", sum.CacheBustCount, sum.ErrorCount))
		out.WriteString(`</div>`)
	}

	// Tokenflation Bars
	out.WriteString(`<div class="card"><h2>Tokenflation &amp; Waste Breakdown</h2>`)
	if b != nil && b.Friction != nil {
		f := b.Friction
		fmt.Fprintf(&out, `<div class="meta">Wasted <strong>%s</strong> of %s tokens (%.1f%%) &middot; Est. Waste: <strong>%s</strong></div>`,
			html.EscapeString(formatInt(f.WastedTokensTotal)),
			html.EscapeString(formatInt(f.TotalTokens)),
			f.WastedPct,
			html.EscapeString(formatUSD(f.EstimatedWasteUSD)))

		buckets := frictionBuckets(f)
		out.WriteString(`<div class="stack-bar" aria-label="Tokenflation waste breakdown">`)
		if f.WastedTokensTotal > 0 {
			for _, bk := range buckets {
				if bk.Tokens <= 0 {
					continue
				}
				pct := float64(bk.Tokens) * 100.0 / float64(f.WastedTokensTotal)
				fmt.Fprintf(&out, `<div class="stack-seg" style="width:%.2f%%;background:%s" title="%s: %s tokens (%.1f%%)"></div>`,
					pct, bk.Color, html.EscapeString(bk.Label), html.EscapeString(formatInt(bk.Tokens)), pct)
			}
		}
		out.WriteString(`</div><div class="legend">`)
		for _, bk := range buckets {
			fmt.Fprintf(&out, `<span class="legend-item"><span class="dot" style="background:%s"></span>%s: <strong>%s</strong></span>`,
				bk.Color, html.EscapeString(bk.Label), html.EscapeString(formatInt(bk.Tokens)))
		}
		out.WriteString(`</div>`)

		if len(f.Findings) > 0 {
			out.WriteString(`<table style="margin-top:14px"><thead><tr><th>Severity</th><th>Kind</th><th>Turns</th><th>Wasted</th><th>Target</th><th>Suggestion</th></tr></thead><tbody>`)
			for _, wf := range sortedFrictionFindings(f.Findings) {
				badgeCls := htmlSeverityClass(wf.Severity)
				target := fallbackStr(wf.Target, wf.ToolName)
				fmt.Fprintf(&out, `<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td>%s (%s)</td><td><code>%s</code></td><td>%s</td></tr>`,
					badgeCls, html.EscapeString(strings.ToUpper(wf.Severity)),
					html.EscapeString(wf.Kind),
					html.EscapeString(fmt.Sprintf("%v", wf.TurnIndices)),
					html.EscapeString(formatInt(wf.WastedTokens)),
					html.EscapeString(formatUSD(wf.WastedUSD)),
					html.EscapeString(fallbackStr(target, "-")),
					html.EscapeString(wf.Suggestion))
			}
			out.WriteString(`</tbody></table>`)
		}
	} else {
		out.WriteString(`<p class="muted">No friction metrics available.</p>`)
	}
	out.WriteString(`</div>`)

	// Per-Host DLP Coverage Matrix + Security Findings
	out.WriteString(`<div class="card"><h2>Per-Host DLP Coverage Matrix &amp; Security Findings</h2>`)
	if b != nil && b.Security != nil {
		sec := b.Security
		fmt.Fprintf(&out, `<p class="meta">Risk Score: <strong>%d/100</strong> &middot; Taint Elevated: <strong>%t</strong> &middot; Slow-Drip Bytes: <strong>%s</strong></p>`,
			sec.RiskScore, sec.TaintElevated, html.EscapeString(formatInt(sec.SlowDripBytes)))

		if len(sec.LockDrift) > 0 {
			out.WriteString(`<ul>`)
			for _, ld := range sec.LockDrift {
				fmt.Fprintf(&out, `<li><span class="badge bad">MCP.LOCK DRIFT</span> <code>%s</code></li>`, html.EscapeString(ld))
			}
			out.WriteString(`</ul>`)
		}

		if len(sec.CoverageMap) > 0 {
			out.WriteString(`<table><thead><tr><th>Host</th><th>Mode</th><th>Matched Rules</th><th>Cloaks</th><th>Rule IDs</th><th>Note</th></tr></thead><tbody>`)
			for _, row := range sec.CoverageMap {
				badge := dlpBadge(row.Mode)
				cls := "warn"
				switch badge {
				case "BLOCKED":
					cls = "bad"
				case "REDACTED", "CLOAKED":
					cls = "ok"
				}
				fmt.Fprintf(&out, `<tr><td><code>%s</code></td><td><span class="badge %s">%s</span></td><td>%d</td><td>%d</td><td><code>%s</code></td><td>%s</td></tr>`,
					html.EscapeString(row.Host), cls, html.EscapeString(badge),
					row.MatchedRuleCount, row.CloakCount,
					html.EscapeString(fallbackStr(strings.Join(row.RuleIDs, ", "), "-")),
					html.EscapeString(fallbackStr(row.Note, "-")))
			}
			out.WriteString(`</tbody></table>`)
		}

		if len(sec.Findings) > 0 {
			out.WriteString(`<table style="margin-top:14px"><thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Action</th><th>Turn</th><th>Host / Tool</th><th>Snippet</th></tr></thead><tbody>`)
			for _, sf := range sec.Findings {
				fmt.Fprintf(&out, `<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td><code>%s</code></td><td>%d</td><td><code>%s / %s</code></td><td><code>%s</code></td></tr>`,
					htmlSeverityClass(sf.Severity),
					html.EscapeString(strings.ToUpper(sf.Severity)),
					html.EscapeString(sf.RuleID),
					html.EscapeString(sf.Category),
					html.EscapeString(strings.ToUpper(sf.Action)),
					sf.TurnIndex,
					html.EscapeString(fallbackStr(sf.Host, "-")),
					html.EscapeString(fallbackStr(sf.ToolName, "-")),
					html.EscapeString(truncateText(singleLine(sf.Snippet), 120)))
			}
			out.WriteString(`</tbody></table>`)
		}
	} else {
		out.WriteString(`<p class="muted">No security report available.</p>`)
	}
	out.WriteString(`</div>`)

	// Interactive Turn Inspector
	out.WriteString(`<div class="card"><h2>Interactive Turn Inspector</h2>`)
	out.WriteString(`<div class="toolbar">
  <input id="turn-search" type="search" placeholder="Filter turns by tool, path, model, cache bust, or text...">
  <button type="button" class="filter-btn active" data-filter="all">All</button>
  <button type="button" class="filter-btn" data-filter="bust">Cache Busts</button>
  <button type="button" class="filter-btn" data-filter="security">Security Flags</button>
  <button type="button" class="filter-btn" data-filter="error">Errors</button>
</div>
<div id="turn-list">`)

	if b != nil && b.Cassette != nil && len(b.Cassette.Turns) > 0 {
		for _, t := range b.Cassette.Turns {
			isBust := strings.EqualFold(t.CacheStatus, "bust") || t.CacheBustReason != ""
			hasSec := len(t.SecurityFlags) > 0
			hasErr := t.StatusCode >= 400
			var toolNames []string
			for _, tc := range t.ToolCalls {
				if tc.TargetPath != "" {
					toolNames = append(toolNames, tc.Name+":"+tc.TargetPath)
				} else {
					toolNames = append(toolNames, tc.Name)
				}
			}
			for _, tr := range t.ToolResults {
				if tr.IsError {
					hasErr = true
				}
			}
			searchText := strings.ToLower(strings.Join([]string{
				t.Model, t.Provider, t.CacheStatus, t.CacheBustReason,
				strings.Join(toolNames, " "), strings.Join(t.SecurityFlags, " "),
				t.TextPreview,
			}, " "))

			fmt.Fprintf(&out, `<div class="turn-card" data-bust="%t" data-security="%t" data-error="%t" data-search="%s">`,
				isBust, hasSec, hasErr, html.EscapeString(searchText))
			fmt.Fprintf(&out, `<div class="turn-head"><span>Turn #%d &middot; <code>%s</code></span><span class="badges">`,
				t.Index, html.EscapeString(fallbackStr(t.Model, fallbackStr(t.Provider, "-"))))
			if t.CacheStatus != "" {
				cCls := "info"
				if isBust {
					cCls = "bad"
				} else if strings.EqualFold(t.CacheStatus, "hit") {
					cCls = "ok"
				}
				fmt.Fprintf(&out, `<span class="badge %s">cache:%s</span>`, cCls, html.EscapeString(t.CacheStatus))
			}
			if hasSec {
				fmt.Fprintf(&out, `<span class="badge bad">sec:%d</span>`, len(t.SecurityFlags))
			}
			if hasErr {
				out.WriteString(`<span class="badge warn">error</span>`)
			}
			fmt.Fprintf(&out, `<span class="badge">in:%s out:%s cr:%s</span></span></div>`,
				html.EscapeString(formatInt(t.Usage.InputTokens)),
				html.EscapeString(formatInt(t.Usage.OutputTokens)),
				html.EscapeString(formatInt(t.Usage.CacheReadTokens)))

			if len(toolNames) > 0 {
				fmt.Fprintf(&out, `<div class="meta">Tools: <code>%s</code></div>`, html.EscapeString(strings.Join(toolNames, ", ")))
			}
			if t.CacheBustReason != "" {
				fmt.Fprintf(&out, `<div class="meta">Cache Bust: %s</div>`, html.EscapeString(t.CacheBustReason))
			}
			if t.TextPreview != "" {
				fmt.Fprintf(&out, `<div class="meta">%s</div>`, html.EscapeString(truncateText(singleLine(t.TextPreview), 180)))
			}
			out.WriteString(`</div>`)
		}
	} else {
		out.WriteString(`<p class="muted">No turns recorded.</p>`)
	}
	out.WriteString(`</div></div>`)

	// CoW VFS Diff Viewer
	out.WriteString(`<div class="card"><h2>CoW VFS Replay &amp; Diff Viewer</h2>`)
	if b != nil && b.Replay != nil {
		r := b.Replay
		fmt.Fprintf(&out, `<p class="meta">Plane: <code>%s</code> &middot; Deterministic: <strong>%t</strong> &middot; Exact: %d &middot; VFS: %d &middot; Fuzzy: %d &middot; Blocked: %d</p>`,
			html.EscapeString(fallbackStr(r.Plane, "-")), r.Deterministic, r.ExactHits, r.VFSHits, r.FuzzyHits, r.BlockedCount)
		if len(r.Mutations) > 0 {
			out.WriteString(`<table><thead><tr><th>Op</th><th>Path</th><th>Bytes</th><th>Reason</th></tr></thead><tbody>`)
			for _, m := range r.Mutations {
				cls := "info"
				if m.Op == "blocked" || m.Op == "delete" {
					cls = "bad"
				} else if m.Op == "create" {
					cls = "ok"
				}
				fmt.Fprintf(&out, `<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td>%d &rarr; %d</td><td>%s</td></tr>`,
					cls, html.EscapeString(strings.ToUpper(m.Op)), html.EscapeString(m.Path),
					m.OldBytes, m.NewBytes, html.EscapeString(fallbackStr(m.Reason, "-")))
			}
			out.WriteString(`</tbody></table>`)
		}
		if strings.TrimSpace(r.UnifiedPatch) != "" {
			out.WriteString(`<div class="patch-box"><pre>`)
			for _, line := range strings.Split(r.UnifiedPatch, "\n") {
				esc := html.EscapeString(line)
				switch {
				case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "@@"):
					fmt.Fprintf(&out, `<span class="patch-hunk">%s</span>`+"\n", esc)
				case strings.HasPrefix(line, "+"):
					fmt.Fprintf(&out, `<span class="patch-add">%s</span>`+"\n", esc)
				case strings.HasPrefix(line, "-"):
					fmt.Fprintf(&out, `<span class="patch-del">%s</span>`+"\n", esc)
				default:
					out.WriteString(esc + "\n")
				}
			}
			out.WriteString(`</pre></div>`)
		}
	} else {
		out.WriteString(`<p class="muted">No CoW VFS replay mutations recorded.</p>`)
	}
	out.WriteString(`</div>`)

	// Optional Trajectory Diff
	if diffOpt != nil {
		out.WriteString(`<div class="card"><h2>Needleman-Wunsch Trajectory Diff</h2>`)
		fmt.Fprintf(&out, `<p class="meta">Baseline: <code>%s</code> (%d steps) vs Candidate: <code>%s</code> (%d steps) &middot; Similarity: <strong>%.1f%%</strong> &middot; First Divergence: <strong>%d</strong> &middot; Token Delta: <strong>%+d (%+.1f%%)</strong></p>`,
			html.EscapeString(fallbackStr(diffOpt.CassetteA, "-")), diffOpt.StepsA,
			html.EscapeString(fallbackStr(diffOpt.CassetteB, "-")), diffOpt.StepsB,
			diffOpt.SimilarityScore*100.0, diffOpt.FirstDivergenceIdx,
			diffOpt.TokenDelta, diffOpt.TokenDeltaPct)
		if len(diffOpt.AlignedSteps) > 0 {
			out.WriteString(`<table><thead><tr><th>#</th><th>Kind</th><th>Run A</th><th>Run B</th><th>Sim</th><th>Reason</th></tr></thead><tbody>`)
			for _, st := range diffOpt.AlignedSteps {
				cls := "ok"
				if st.Kind == "drift" || st.Kind == "substitute" {
					cls = "warn"
				} else if st.Kind != "match" {
					cls = "bad"
				}
				fmt.Fprintf(&out, `<tr><td>%d</td><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td>%.0f%%</td><td>%s</td></tr>`,
					st.AlignIndex, cls, html.EscapeString(strings.ToUpper(st.Kind)),
					html.EscapeString(formatSideStep(st.TurnA, st.ToolA, st.TargetA)),
					html.EscapeString(formatSideStep(st.TurnB, st.ToolB, st.TargetB)),
					st.Similarity*100.0,
					html.EscapeString(formatStepNotes(st)))
			}
			out.WriteString(`</tbody></table>`)
		}
		out.WriteString(`</div>`)
	}

	out.WriteString(`<script>
(function() {
  var searchEl = document.getElementById('turn-search');
  var btns = document.querySelectorAll('.filter-btn');
  var cards = document.querySelectorAll('.turn-card');
  var activeFilter = 'all';

  function applyFilters() {
    var q = (searchEl && searchEl.value ? searchEl.value : '').trim().toLowerCase();
    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var matchFilter = true;
      if (activeFilter === 'bust') matchFilter = card.getAttribute('data-bust') === 'true';
      else if (activeFilter === 'security') matchFilter = card.getAttribute('data-security') === 'true';
      else if (activeFilter === 'error') matchFilter = card.getAttribute('data-error') === 'true';
      var hay = card.getAttribute('data-search') || '';
      var matchText = !q || hay.indexOf(q) !== -1;
      card.classList.toggle('hidden', !(matchFilter && matchText));
    }
  }

  if (searchEl) {
    searchEl.addEventListener('input', applyFilters);
  }
  for (var j = 0; j < btns.length; j++) {
    btns[j].addEventListener('click', function() {
      for (var k = 0; k < btns.length; k++) btns[k].classList.remove('active');
      this.classList.add('active');
      activeFilter = this.getAttribute('data-filter') || 'all';
      applyFilters();
    });
  }
})();
</script>
</div>
</body>
</html>
`)

	return out.String()
}

func writeHTMLKPI(out *strings.Builder, label, val string) {
	fmt.Fprintf(out, `<div class="card"><div class="kpi-label">%s</div><div class="kpi-val">%s</div></div>`,
		html.EscapeString(label), html.EscapeString(val))
}

func htmlSeverityClass(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "bad"
	case "medium":
		return "warn"
	default:
		return "info"
	}
}
