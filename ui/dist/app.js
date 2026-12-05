(function () {
  const state = { bundles: [], diff: null, selected: 0 };

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function setupTabs() {
    document.querySelectorAll("#tabs .tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const panel = document.getElementById("panel-" + btn.dataset.tab);
        if (panel) panel.classList.add("active");
      });
    });
  }

  async function loadState() {
    const res = await fetch("/api/state");
    const data = await res.json();
    state.bundles = data.bundles || [];
    state.diff = data.diff || null;
    if (state.selected >= state.bundles.length) state.selected = 0;
    renderAll();
    loadSVG();
  }

  async function loadSVG() {
    try {
      const r = await fetch("/api/svg");
      if (r.ok) {
        document.getElementById("svgSlot").innerHTML = await r.text();
      }
    } catch (_) {}
  }

  function renderAll() {
    const sel = document.getElementById("sessionSelect");
    sel.innerHTML = "";
    state.bundles.forEach((b, i) => {
      const opt = document.createElement("option");
      opt.value = i;
      opt.textContent = (b.cassette?.id || "session-" + i) + " (" + (b.cassette?.harness || "?") + ")";
      if (i === state.selected) opt.selected = true;
      sel.appendChild(opt);
    });
    sel.onchange = () => {
      state.selected = Number(sel.value) || 0;
      renderBundle();
    };
    renderBundle();
    renderDiff();
  }

  function renderBundle() {
    const b = state.bundles[state.selected];
    const kpi = document.getElementById("kpiGrid");
    if (!b || !b.cassette) {
      kpi.innerHTML = '<div class="kpi"><div class="kpi-label">Status</div><div class="kpi-val">No Cassette Loaded</div></div>';
      return;
    }
    const c = b.cassette;
    const f = b.friction || {};
    const sec = b.security || {};
    const cards = [
      ["Cassette", esc(c.id)],
      ["Efficiency Score", (f.score ?? 100) + " / 100"],
      ["Total Tokens", (f.totalTokens || 0).toLocaleString()],
      ["Wasted Tokens", (f.wastedTokensTotal || 0).toLocaleString() + " (" + Number(f.wastedPct || 0).toFixed(1) + "%)"],
      ["Cache Busts", c.summary?.cacheBustCount || 0],
      ["Security Gate", sec.passed ? '<span class="badge-ok">PASS</span>' : '<span class="badge-bad">BLOCK / RISK ' + (sec.riskScore || 0) + '</span>']
    ];
    kpi.innerHTML = cards.map(([l, v]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div></div>`).join("");

    const total = Math.max(1, f.totalTokens || 1);
    const buckets = [
      ["Schema Tax", f.schemaTaxTokens || 0],
      ["Duplicate Reads", f.duplicateReadTokens || 0],
      ["Grep Thrash", f.grepThrashTokens || 0],
      ["Oversized Bloat", f.oversizedBloatTokens || 0],
      ["Failed Loops", f.failedLoopTokens || 0],
      ["Cache Bust Penalty", f.cacheBustPenaltyTokens || 0]
    ];
    document.getElementById("frictionBars").innerHTML = buckets.map(([name, val]) => {
      const pct = Math.min(100, (val * 100) / total);
      return `<div class="bar-row"><div class="bar-meta"><span>${name}</span><span>${val.toLocaleString()} tok</span></div><div class="bar-track"><div class="bar-fill" style="width:${pct.toFixed(1)}%"></div></div></div>`;
    }).join("");

    document.getElementById("frictionFindings").innerHTML = (f.findings || []).map((x) =>
      `<div class="finding sev-${esc(x.severity)}"><strong>${esc(x.kind)}</strong> · ${esc(x.toolName)} ${esc(x.target)}<div class="muted">${esc(x.suggestion)} (-${x.wastedTokens} tok)</div></div>`
    ).join("") || '<p class="muted">Zero waste anomalies flagged.</p>';

    document.getElementById("turnWaterfall").innerHTML = (c.turns || []).map((t) => {
      const tools = (t.toolCalls || []).map((tc) => `<span class="tool-chip">${esc(tc.name)} ${esc(tc.targetPath || tc.command || "")}</span>`).join("");
      return `<div class="turn-row"><div class="turn-head"><span>Turn #${t.index} · ${esc(t.model || t.provider)}</span><span>in=${t.usage?.inputTokens || 0} out=${t.usage?.outputTokens || 0} cacheRead=${t.usage?.cacheReadTokens || 0} status=${esc(t.cacheStatus || "ok")}</span></div><div>${tools || '<span class="muted">text response</span>'}</div></div>`;
    }).join("");

    document.getElementById("coverageTable").innerHTML =
      "<tr><th>Host</th><th>Mode</th><th>Rules Matched</th><th>Cloaked</th></tr>" +
      ((sec.coverageMap || []).map((r) => `<tr><td>${esc(r.host)}</td><td>${esc(r.mode)}</td><td>${r.matchedRuleCount}</td><td>${r.cloakCount || 0}</td></tr>`).join("") || '<tr><td colspan="4" class="muted">No hosts observed</td></tr>');

    document.getElementById("secFindings").innerHTML = (sec.findings || []).map((x) =>
      `<div class="finding sev-${esc(x.severity)}"><strong>[${esc(x.severity)}] ${esc(x.ruleId)}</strong> (${esc(x.category)}, blocked=${x.blocked})<div class="muted">${esc(x.snippet)}</div></div>`
    ).join("") || '<p class="badge-ok">All capability, DLP, CUA, and mcp.lock checks passed.</p>';
  }

  function renderDiff() {
    const d = state.diff;
    const sum = document.getElementById("diffSummary");
    const tbl = document.getElementById("diffTable");
    if (!d) {
      sum.innerHTML = '<p class="muted">Load or import at least 2 cassettes to run Needleman-Wunsch alignment.</p>';
      tbl.innerHTML = "";
      return;
    }
    sum.innerHTML = `<p><strong>${esc(d.cassetteA)}</strong> &rarr; <strong>${esc(d.cassetteB)}</strong> · Similarity: <strong>${(Number(d.similarityScore || 0) * 100).toFixed(1)}%</strong> · Token Delta: <strong>${d.tokenDelta >= 0 ? "+" : ""}${d.tokenDelta}</strong> (${Number(d.tokenDeltaPct || 0).toFixed(1)}%) · First Divergence: <strong>#${d.firstDivergenceIdx}</strong></p>`;
    tbl.innerHTML =
      "<tr><th>#</th><th>Kind</th><th>Base Step</th><th>PR Step</th><th>Sim</th><th>Notes</th></tr>" +
      (d.alignedSteps || []).map((st) => `<tr><td>${st.alignIndex}</td><td>${esc(st.kind)}</td><td>${esc(st.toolA)} ${esc(st.targetA)}</td><td>${esc(st.toolB)} ${esc(st.targetB)}</td><td>${Number(st.similarity || 0).toFixed(2)}</td><td>${esc(st.reason)}</td></tr>`).join("");
  }

  document.getElementById("runReplayBtn").onclick = async () => {
    const tool = document.getElementById("vfsTool").value.trim() || "Bash";
    const args = document.getElementById("vfsArgs").value.trim() || "{}";
    const b = state.bundles[state.selected];
    const kind = tool.toLowerCase() === "read" ? "fs_read" : tool.toLowerCase() === "write" ? "fs_write" : tool.toLowerCase() === "grep" ? "fs_search" : "shell";
    const res = await fetch("/api/replay", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        cassetteId: b?.cassette?.id || "",
        calls: [{ callId: "ui-test", seq: 0, kind, name: tool, rawArgs: args }]
      })
    });
    document.getElementById("replayResult").textContent = JSON.stringify(await res.json(), null, 2);
  };

  document.getElementById("importFile").onchange = (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => { document.getElementById("importText").value = String(reader.result || ""); };
    reader.readAsText(f);
  };

  document.getElementById("importBtn").onclick = async () => {
    const content = document.getElementById("importText").value;
    const msg = document.getElementById("importMsg");
    const r = await fetch("/api/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, hint: "ui-paste.jsonl" })
    });
    if (!r.ok) {
      msg.textContent = "Import failed: " + (await r.text());
      return;
    }
    msg.textContent = "Imported locally.";
    state.selected = 0;
    await loadState();
  };

  document.getElementById("discoverBtn").onclick = async () => {
    const r = await fetch("/api/discover");
    const d = await r.json();
    document.getElementById("discoverList").innerHTML = (d.sessions || []).slice(0, 20).map((s) =>
      `<div class="finding"><strong>${esc(s.Harness)}</strong> · ${esc(s.ID)}<div class="muted">${esc(s.Path)} (${s.SizeBytes} B)</div></div>`
    ).join("") || '<p class="muted">No local transcripts detected in standard agent directories.</p>';
  };

  setupTabs();
  loadState();
})();
