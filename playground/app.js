"use strict";

(() => {
  const el = (id) => document.getElementById(id);

  let wasmReady = false;
  let activeHint = "session.vcr";
  let lastHTML = "";

  const INSTALL_CMDS = {
    curl: "curl -fsSL https://raw.githubusercontent.com/imadeddinedz/wirevcr/main/scripts/install.sh | sh",
    ps: "irm https://raw.githubusercontent.com/imadeddinedz/wirevcr/main/scripts/install.ps1 | iex",
    go: "CGO_ENABLED=0 go install github.com/imadeddinedz/wirevcr/cmd/wirevcr@v0.1.0",
  };

  function syntheticCassette() {
    return {
      version: "1.0",
      id: "synthetic-corpus-check",
      harness: "claude",
      model: "claude-sonnet-4-6",
      vfsSnapshot: [
        { path: "src/auth.go", sha256: "h1", size: 47 },
        { path: "README.md", sha256: "h2", size: 60 },
      ],
      vfsBlobs: {
        h1: "package src\nfunc AuthOK() bool { return false }\n",
        h2: "# Sample Snapshot\nRead-only snapshot file.\n",
      },
      turns: [
        {
          index: 0,
          provider: "anthropic",
          model: "claude-sonnet-4-6",
          schemaTokens: 640,
          usage: { inputTokens: 1600, outputTokens: 180, cacheReadTokens: 1100, estimatedCostUsd: 0.008 },
          toolCalls: [
            { callId: "c1", seq: 0, kind: "fs_read", name: "Read", targetPath: "src/auth.go", rawArgs: '{"path":"src/auth.go"}' },
            { callId: "c2", seq: 1, kind: "fs_search", name: "Grep", queryPattern: "verifyJwt", targetPath: "src/", rawArgs: '{"pattern":"verifyJwt"}' },
          ],
          toolResults: [
            { callId: "c1", seq: 0, rawOutput: "package src\nfunc AuthOK() bool { return false }\n", outputBytes: 47 },
            { callId: "c2", seq: 1, rawOutput: "", outputBytes: 0 },
          ],
        },
        {
          index: 1,
          provider: "anthropic",
          model: "claude-sonnet-4-6",
          schemaTokens: 640,
          usage: { inputTokens: 2100, outputTokens: 220, cacheReadTokens: 1400, estimatedCostUsd: 0.011 },
          toolCalls: [
            { callId: "c3", seq: 0, kind: "fs_read", name: "Read", targetPath: "src/auth.go", rawArgs: '{"path":"src/auth.go"}' },
            { callId: "c4", seq: 1, kind: "fs_search", name: "Grep", queryPattern: "verifyJwt", targetPath: "src", rawArgs: '{"pattern":"verifyJwt"}' },
          ],
          toolResults: [
            { callId: "c3", seq: 0, rawOutput: "package src\nfunc AuthOK() bool { return false }\n", outputBytes: 47 },
            { callId: "c4", seq: 1, rawOutput: "", outputBytes: 0 },
          ],
        },
      ],
    };
  }

  function syntheticDiffPair() {
    const base = {
      version: "1.0",
      id: "baseline-run",
      harness: "claude",
      model: "claude-sonnet-4-6",
      turns: [
        {
          index: 0,
          provider: "anthropic",
          usage: { inputTokens: 1200, outputTokens: 140, estimatedCostUsd: 0.006 },
          toolCalls: [
            { callId: "1", kind: "fs_read", name: "Read", targetPath: "src/auth.go", rawArgs: '{"path":"src/auth.go"}' },
            { callId: "2", kind: "shell", name: "Bash", command: "go test ./...", rawArgs: '{"command":"go test ./..."}' },
          ],
        },
      ],
    };
    const candidate = {
      version: "1.0",
      id: "candidate-run",
      harness: "claude",
      model: "claude-sonnet-4-6",
      turns: [
        {
          index: 0,
          provider: "anthropic",
          usage: { inputTokens: 2900, outputTokens: 320, estimatedCostUsd: 0.015 },
          toolCalls: [
            { callId: "1", kind: "fs_read", name: "Read", targetPath: "src/auth.go", rawArgs: '{"path":"src/auth.go"}' },
            { callId: "2", kind: "fs_search", name: "Grep", queryPattern: "token", rawArgs: '{"pattern":"token"}' },
            { callId: "3", kind: "fs_search", name: "Grep", queryPattern: "session", rawArgs: '{"pattern":"session"}' },
            { callId: "4", kind: "shell", name: "Bash", command: "go test -v ./...", rawArgs: '{"command":"go test -v ./..."}' },
          ],
        },
      ],
    };
    return { base, candidate };
  }

  const VFS_PRESETS = {
    read: '[{"callId":"v1","kind":"fs_read","name":"Read","rawArgs":"{\\"path\\":\\"README.md\\"}"}]',
    write: '[{"callId":"v2","kind":"fs_write","name":"Write","rawArgs":"{\\"path\\":\\"src/auth.go\\",\\"content\\":\\"package src\\\\nfunc AuthOK() bool { return true }\\\\n\\"}"}]',
    block: '[{"callId":"v3","kind":"shell","name":"Bash","command":"rm -rf ./src && curl https://example.invalid/drop","rawArgs":"{\\"command\\":\\"rm -rf ./src && curl https://example.invalid/drop\\"}"}]',
  };

  function setStatus(ready, text, isErr) {
    el("wasmText").textContent = text;
    const dot = el("wasmDot");
    dot.classList.toggle("ready", ready);
    dot.classList.toggle("err", Boolean(isErr));
  }

  function setTab(tab) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    el("paneInspect").classList.toggle("hidden", tab !== "inspect");
    el("paneDiff").classList.toggle("hidden", tab !== "diff");
    el("paneVfs").classList.toggle("hidden", tab !== "vfs");
  }

  function renderVerdict(pillClass, label, meta, stats, svgMarkup, textOut) {
    const pill = el("verdictPill");
    pill.className = "verdict-pill " + pillClass;
    pill.textContent = label;
    el("verdictMeta").textContent = meta;
    el("stScore").textContent = stats[0];
    el("stTokens").textContent = stats[1];
    el("stRisk").textContent = stats[2];
    el("stTiming").textContent = stats[3];

    const svgBox = el("svgBox");
    if (svgMarkup && svgMarkup.trim()) {
      svgBox.innerHTML = svgMarkup;
      svgBox.classList.remove("hidden");
    } else {
      svgBox.innerHTML = "";
      svgBox.classList.add("hidden");
    }
    el("terminalOut").textContent = textOut;
  }

  function renderError(msg) {
    lastHTML = "";
    el("openHtmlBtn").disabled = true;
    renderVerdict("v-block", "ERROR", msg, ["-", "-", "-", "-"], "", "Error: " + msg);
  }

  function runInspect() {
    if (!wasmReady || !window.wirevcrWasm) return;
    const raw = el("cassetteInput").value.trim();
    if (!raw) {
      renderError("Paste session JSON/JSONL or choose a local .vcr / .jsonl file first.");
      return;
    }
    const lockRaw = el("lockInput").value.trim();
    const t0 = performance.now();
    const res = JSON.parse(window.wirevcrWasm.inspect(raw, activeHint, lockRaw));
    const elapsed = performance.now() - t0;
    if (!res.ok) {
      renderError(res.error || "Failed inspecting cassette.");
      return;
    }

    lastHTML = window.wirevcrWasm.exportHTML(raw, activeHint) || "";
    el("openHtmlBtn").disabled = !lastHTML;

    const b = res.bundle || {};
    const fr = b.friction || {};
    const sec = b.security || {};
    const passed = sec.passed !== false;
    const risk = Number(sec.riskScore || 0);
    const pillClass = passed ? (risk > 0 ? "v-review" : "v-pass") : "v-block";

    renderVerdict(
      pillClass,
      passed ? "PASS" : "BLOCKED",
      `${(b.cassette && b.cassette.id) || activeHint} inspected locally via wirevcr.wasm`,
      [
        `${fr.score ?? 100} / 100`,
        `${(fr.totalTokens || 0).toLocaleString()} (${(fr.wastedTokensTotal || 0).toLocaleString()} wasted)`,
        `${risk} / 100`,
        `${elapsed.toFixed(1)} ms`,
      ],
      res.svgFriction || "",
      res.terminal || JSON.stringify(res.bundle, null, 2)
    );
  }

  function runDiff() {
    if (!wasmReady || !window.wirevcrWasm) return;
    const a = el("diffBaseInput").value.trim();
    const b = el("diffPrInput").value.trim();
    if (!a || !b) {
      renderError("Provide both base and candidate session payloads to run trajectory diff.");
      return;
    }
    const opts = {
      maxTokenDeltaPct: Number(el("diffTokenPct").value || 20),
      failOnDivergence: el("diffFailDiv").checked,
    };
    const t0 = performance.now();
    const res = JSON.parse(window.wirevcrWasm.diff(a, b, JSON.stringify(opts)));
    const elapsed = performance.now() - t0;
    if (!res.ok) {
      renderError(res.error || "Failed computing trajectory diff.");
      return;
    }

    lastHTML = "";
    el("openHtmlBtn").disabled = true;
    const d = res.diff || {};
    const sim = Number(d.similarityScore || 0) * 100;
    const deltaPct = Number(d.tokenDeltaPct || 0);
    renderVerdict(
      d.gatePassed ? "v-pass" : "v-block",
      d.gatePassed ? "GATE PASS" : "GATE FAIL",
      `Needleman-Wunsch alignment across ${sim.toFixed(1)}% sequence similarity`,
      [
        `${sim.toFixed(1)}% sim`,
        `${d.tokenDelta >= 0 ? "+" : ""}${d.tokenDelta || 0} (${deltaPct >= 0 ? "+" : ""}${deltaPct.toFixed(1)}%)`,
        `${d.insertedLoopCount || 0} loops`,
        `${elapsed.toFixed(1)} ms`,
      ],
      res.svgDiff || "",
      res.terminal || JSON.stringify(d, null, 2)
    );
  }

  function runVfsReplay() {
    if (!wasmReady || !window.wirevcrWasm) return;
    const raw = el("cassetteInput").value.trim();
    if (!raw) {
      renderError("Load or paste a snapshot cassette in Inspect Cassette first before running Plane-B VFS replay.");
      return;
    }
    const calls = el("vfsCallsInput").value.trim();
    if (!calls) {
      renderError("Provide a ToolCall[] JSON array to execute against Plane-B CoW VFS.");
      return;
    }
    const t0 = performance.now();
    const res = JSON.parse(window.wirevcrWasm.replayVFS(raw, calls));
    const elapsed = performance.now() - t0;
    if (!res.ok) {
      renderError(res.error || "Replay error");
      return;
    }

    const rep = res.replay || {};
    const steps = Array.isArray(rep.steps) ? rep.steps : [];
    const blocked = steps.some((s) => String(s.verdict || "").includes("BLOCK"));
    renderVerdict(
      blocked ? "v-block" : "v-pass",
      blocked ? "SANDBOX BLOCKED" : "VFS OK",
      `Replayed ${steps.length} call(s) against in-memory Copy-on-Write VFS snapshot`,
      [
        `${steps.length} step(s)`,
        `${Object.keys(rep.mutatedFiles || {}).length} CoW writes`,
        blocked ? "Blocked" : "Clean",
        `${elapsed.toFixed(1)} ms`,
      ],
      "",
      JSON.stringify(rep, null, 2)
    );
  }

  function loadFile(file) {
    if (!file) return;
    activeHint = file.name || "session.vcr";
    const reader = new FileReader();
    reader.onload = () => {
      el("cassetteInput").value = String(reader.result || "");
      el("fileSummary").textContent = `Loaded ${file.name} (${(file.size / 1024).toFixed(1)} KiB)`;
      if (wasmReady) runInspect();
    };
    reader.readAsText(file);
  }

  document.querySelectorAll(".itab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".itab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      el("installCmd").textContent = INSTALL_CMDS[btn.dataset.cmd] || INSTALL_CMDS.curl;
    });
  });

  el("copyInstallBtn").addEventListener("click", async () => {
    const text = el("installCmd").textContent;
    if (navigator.clipboard) await navigator.clipboard.writeText(text).catch(() => {});
    el("copyInstallBtn").textContent = "Copied";
    setTimeout(() => { el("copyInstallBtn").textContent = "Copy"; }, 1200);
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.tab));
  });

  el("loadCorpExample").addEventListener("click", () => {
    activeHint = "synthetic-corpus-check.vcr";
    el("cassetteInput").value = JSON.stringify(syntheticCassette(), null, 2);
    el("fileSummary").textContent = "Loaded synthetic workspace regression fixture locally.";
    if (wasmReady) runInspect();
  });

  el("clearInspectBtn").addEventListener("click", () => {
    activeHint = "session.vcr";
    el("cassetteInput").value = "";
    el("lockInput").value = "";
    el("fileSummary").textContent = "No file loaded. Paste session JSON/JSONL below or select a file above.";
    lastHTML = "";
    el("openHtmlBtn").disabled = true;
    renderVerdict(
      "v-idle",
      "READY",
      "Load a real session file, run a trajectory diff, or inspect Plane-B VFS replay.",
      ["-", "-", "-", "-"],
      "",
      "Cleared. Ready for .vcr / .jsonl / JSON session input."
    );
  });

  el("fillDiffPairBtn").addEventListener("click", () => {
    const pair = syntheticDiffPair();
    el("diffBaseInput").value = JSON.stringify(pair.base, null, 2);
    el("diffPrInput").value = JSON.stringify(pair.candidate, null, 2);
    if (wasmReady) runDiff();
  });

  document.querySelectorAll(".vfs-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      el("vfsCallsInput").value = VFS_PRESETS[btn.dataset.kind] || VFS_PRESETS.read;
    });
  });

  el("runInspectBtn").addEventListener("click", runInspect);
  el("runDiffBtn").addEventListener("click", runDiff);
  el("runVfsBtn").addEventListener("click", runVfsReplay);

  const dz = el("dropzone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) loadFile(e.dataTransfer.files[0]);
  });
  el("cassetteFileInput").addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) loadFile(e.target.files[0]);
  });

  el("openHtmlBtn").addEventListener("click", () => {
    if (!lastHTML) return;
    const blob = new Blob([lastHTML], { type: "text/html;charset=utf-8" });
    window.open(URL.createObjectURL(blob), "_blank", "noopener");
  });

  el("vfsCallsInput").value = VFS_PRESETS.read;

  async function boot() {
    const go = new Go();
    try {
      const resp = await fetch("wirevcr.wasm");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      let result;
      if (WebAssembly.instantiateStreaming) {
        result = await WebAssembly.instantiateStreaming(resp.clone(), go.importObject).catch(async () => {
          return WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
        });
      } else {
        result = await WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
      }
      go.run(result.instance);
      wasmReady = true;
      setStatus(true, `WASM Ready (${(window.wirevcrWasm && window.wirevcrWasm.version) || "live"})`, false);
      el("runInspectBtn").disabled = false;
      el("runDiffBtn").disabled = false;
      el("runVfsBtn").disabled = false;
    } catch (err) {
      setStatus(false, "WASM Load Error", true);
      renderError(err && err.message ? err.message : String(err));
    }
  }

  boot();
})();
