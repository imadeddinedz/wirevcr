# WireVCR Design Specification (`2026-12-04`)

## 1. Intent & Why This Exists
AI coding agents (`Claude Code`, `Codex CLI`, `Gemini CLI`, `OpenCode`, `Antigravity`, `Cursor`) and MCP tools fail silently along three axes that passive session viewers (`claude-tap`, `agentsview`) and un-sandboxed proxies (`OrcaReplay`) do not solve:
1. **Unsafe Replay & Drift Blindness:** Editing two lines in `CLAUDE.md`, `SKILL.md`, a prompt, or an MCP server silently changes downstream tool calls, breaks prompt caches, triggers duplicate `read_file`/`grep` thrashing loops, or executes real side effects against disk/APIs during replay.
2. **Untracked Tokenflation & Prompt-Cache Busts:** Teams burn 2x–5x API spend on fixed MCP `tools/list` schema overhead, repeated unchanged file reads, redundant failed search loops, oversized >16 KB tool outputs, and mid-session system/prefix mutations that invalidate `cache_read_input_tokens`.
3. **Wire-Level Capability & Supply-Chain Gaps:** Unconstrained `stdio` / `Streamable HTTP` MCP tools are vulnerable to rug pulls (`tools/list` mid-session mutation), hidden Unicode smuggling / imperative prompt poisoning, slow-drip `tasks/update` exfiltration, SQL write escalation, secret-detector/redactor mismatches, and accidental `.claude/settings.local.json` credential leakage.

`wirevcr` solves all three in **one dependency-free pure-Go (`CGO_ENABLED=0`) static binary** whose core engine also compiles directly to **`js/wasm`** for a zero-install interactive browser playground.

## 2. Core Engineering Pillars

### Pillar A: Dual-Plane Multi-Protocol Recorder & 5 Offline Importers
- **LLM Wire Proxy (`internal/proxy`):** Local reverse/forward proxy supporting HTTPS CONNECT MITM (plus reverse-proxy base-URL overrides `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE_URL`) preserving `NO_PROXY`, `Set-Cookie`, HTTP `401` error bodies, and `--ignore-hosts` passthrough.
  - Decoders: Anthropic `/v1/messages` SSE (`thinking`, `tool_use`, cache tokens), OpenAI `/v1/responses` & `/v1/chat/completions` SSE (handling empty-choice trailing usage chunks and `response.output_item.added`), Google Gemini `generateContent`/`streamGenerateContent?alt=sse` (preserving opaque `thoughtSignature`).
- **Bidirectional MCP Wire Proxy (`internal/mcpproxy`):** Transparent `stdio` NDJSON wrapper (preserving child stderr and clean process-group teardown) + Streamable HTTP/SSE proxy supporting `2025-11-25` stateful (`Mcp-Session-Id`) and `2026-07-28` stateless (`Mcp-Method`, `Mcp-Name`, `tasks/update`, `ui://`) headers.
- **Zero-Proxy Offline Importers (`internal/importer`):** Immediate day-1 utility reading real existing transcripts from Claude Code (`~/.claude/projects/*/*.jsonl`), OpenAI Codex CLI (`~/.codex/sessions`), OpenCode (JSON & pure-Go SQLite reader), Gemini CLI JSON, and Antigravity (`transcript.jsonl`).
- **Content-Addressed `.vcr` Cassette Format (`internal/cassette`):** Deterministic JSONL/tar-free portable bundle storing turns, normalized AST hashes, protocol events, and SHA-256 deduplicated VFS snapshot blobs, plus high-entropy secret scrubbing for `wirevcr export --share`.

### Pillar B: 4-Rung Virtual CoW Overlay Replay (`internal/vfs`)
Unlike `OrcaReplay` ("replay is not a sandbox"), `wirevcr replay` separates:
- **Plane A (CLI Sandbox Run):** Isolated workspace snapshot + wrapper shims + mocked MCP responder + HTTP replay upstream.
- **Plane B (Pure-Go In-Memory `io/fs` CoW VFS Engine — OS & WASM):**
  1. **Rung 1 — Exact Canonical AST Match:** Normalized `{tool, sorted-arg-json}` hash hits cassette result in `O(1)`.
  2. **Rung 2 — In-Memory CoW `io/fs` Resolution:** Divergent `Read`, `Stat`, `ListDir`, `Glob`, and `Grep` calls answer deterministically from the cassette's captured file snapshot + in-memory CoW write/delete layer without ever touching host disk.
  3. **Rung 3 — Normalized Schema Similarity Fallback:** Thresholded Jaccard/token similarity on read-only parameterized calls, explicitly tagged `fuzzy`.
  4. **Rung 4 — Safe Mutation Block (`SANDBOX_BLOCKED`):** Mutating shell/SQL/network/MCP calls outside exact replay matches are safely trapped and logged into a clean unified CoW diff preview.

### Pillar C: Needleman-Wunsch Structural Trajectory Diff & Cache-Bust Detector (`internal/diff`)
- Uses Needleman-Wunsch global sequence alignment over turn-level normalized tool-call ASTs (scoring exact tool+target match, same-tool argument drift, substitution, and gap/loop insertion penalties) to isolate `FirstDivergenceStep`, repeated retry loops, argument field deltas, and metric deltas.
- Scans `[system_prompt, tools_schema, prefix_messages]` SHA-256 digests turn-by-turn to pinpoint exact prompt-cache breakpoints (`cache_bust`).

### Pillar D: Tokenflation & Friction Attribution Engine (`internal/friction`)
- Computes byte/token & cost waste across 6 deterministic categories: `schema_tax`, `duplicate_read`, `grep_thrash`, `oversized_bloat`, `failed_loop`, and `cache_bust`.
- Persists append-only local ROI receipts (`wirevcr gain` / `stats`) tracking cumulative wasted/saved tokens across sessions without bloating disk.

### Pillar E: Capability Policy, `mcp.lock`, Secret Cloaking & Per-Host DLP Map (`internal/security`)
- **Single-Source-of-Truth DLP Engine:** One deterministic regex + Shannon-entropy rule table powers detection, redaction, secret cloaking (`VCR_SECRET_<id>` dummy tokens swapped in-flight for allowlisted hosts and scrubbed from response bodies), and `wirevcr security-map` per-host coverage reports (`blocked | redacted | cloaked | forwarded_raw`).
- **`mcp.lock` Supply-Chain Pinning:** Canonical SHA-256 digests over MCP tool definitions & `ui://` URIs, Unicode tag smuggling (`U+E0000..E007F`), imperative injection patterns, slow-drip `tasks/update` byte accumulators, SQL AST read-only verification (`SELECT` vs DML/DDL), destructive shell pattern blocking, and session IFC tainting (sensitive `.env`/`.ssh` reads tainting subsequent external egress calls).

### Pillar F: Dual-Build Visualization & Integration Stack
- **CLI + CI Gate (`cmd/wirevcr`):** `audit`, `record`, `wrap`, `import`, `replay`, `diff`, `friction`, `gain`, `lock`, `security-map`, `assert`, `export`, `tui`, `serve`, `mcp`, `setup`, `skills`, `doctor`, `version`.
- **Interactive Pure-Go TUI (`internal/tui`):** Keyboard-driven ANSI split-pane viewer with search, alignment view, CoW FS diff pane, and HITL policy approval mode.
- **Embedded Local SPA + Portable Single-File HTML + SVGs (`ui/`, `internal/server`, `internal/report`):** Zero external network requests, DNS-rebinding `Host` guard (`127.0.0.1` only), SARIF 2.1.0, `$GITHUB_STEP_SUMMARY` Markdown, and Flamegraph/Alignment SVG generators.
- **`js/wasm` Browser Playground (`cmd/wirevcr-wasm` + `playground/`):** Compiles pure-Go `internal/{cassette,diff,vfs,friction,security,report}` straight to WebAssembly so anyone can load real scenarios or inspect/diff `.vcr`/`.jsonl` files 100% locally in-browser on GitHub Pages.
- **Native `stdio` MCP Server (`internal/mcp`) & Multi-Agent Installer (`wirevcr setup`):** Self-inspecting tools for Claude Code, Codex, Gemini CLI, OpenCode, Cursor, Antigravity, Windsurf, plus Composite GitHub Action (`action.yml`), GoReleaser (`.goreleaser.yaml`), `install.{sh,ps1}`, `npx`, and Python `uvx` wrappers.

## 3. Global Constraints
- Go module `github.com/imadeddinedz/wirevcr`, Go `1.27+`, strict `CGO_ENABLED=0` across `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/amd64`, `android/arm64`, and `js/wasm`.
- Pure packages (`types`, `cassette`, `diff`, `vfs`, `friction`, `security`, `report`, `importer` parsers) MUST compile cleanly under BOTH native OS builds and `GOOS=js GOARCH=wasm`.
- Zero LLM API keys required; 100% offline/local execution by default.
- Permissive MIT License. No cloud uploads, no unverified benchmark claims.
- All host paths, tokens, and secrets sanitized on export and stripped from committed artifacts/benchmarks.

## 4. Honest Limitations
- Reverse/forward proxy capture sees plaintext HTTP/SSE cleanly; system HTTPS interception inside arbitrary external binaries relies on respecting `HTTPS_PROXY` + CA env vars (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`) unless `--base-url` proxy mode is used.
- Offline session importers (`claude`, `codex`, `opencode`, `gemini`, `antigravity`) provide complete Tokenflation/Friction, Needleman-Wunsch Diff, and DLP/Entropy auditing, while Plane-B CoW VFS replay is richest when file snapshots exist in `.vcr` cassettes or via `--workspace`.
- Browser `js/wasm` playground operates 100% locally on uploaded/embedded `.vcr`/`.jsonl` traces and CoW VFS state; live TCP/stdio proxying runs natively via CLI.
