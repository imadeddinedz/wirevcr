# WireVCR Implementation Plan

> **For agentic workers:** Dispatched in synchronized waves under the Lead Coordinator (`writing-plans` + `self-improving-team` contract). Every worker owns strictly disjoint paths, compiles against `internal/types`, runs `go test -count=1` on its owned packages before reporting, and preserves `js/wasm` compatibility where required.

**Goal:** Build `wirevcr`, a single-binary pure-Go (`CGO_ENABLED=0`) wire-level AI coding-agent & MCP flight recorder, CoW VFS sandbox replay engine, Needleman-Wunsch structural trajectory differ, Tokenflation/cache-bust profiler, capability firewall (`mcp.lock` + per-host DLP matrix + secret cloaking), interactive TUI/Web UI, MCP server, and `js/wasm` browser playground.

**Architecture:** Strict 2-layer separation:
- **WASM-Clean Pure Core (`internal/{types,cassette,vfs,diff,friction,security,importer,report}`):** Zero OS sockets, zero `os/exec`, zero CGO. Shared verbatim between native CLI binaries and `cmd/wirevcr-wasm` (`js/wasm` browser playground).
- **Native Runtime (`internal/{platform,proxy,mcpproxy,sandbox,tui,server,mcp}`, `cmd/wirevcr`):** Loopback HTTP/SSE/CONNECT MITM proxy, `stdio` + Streamable HTTP MCP multiplexer, Plane-A CLI workspace sandbox, interactive ANSI TUI, and embedded web inspector (`ui/dist`).

**Tech Stack:** Go `1.27+` (`CGO_ENABLED=0`, stdlib + `golang.org/x/net v0.63.0`), `js/wasm` + `wasm_exec.js`, vanilla HTML/CSS/SVG/ESM SPA, GitHub Actions + GoReleaser.

## Global Constraints
- Module: `github.com/imadeddinedz/wirevcr`
- Pure Go `CGO_ENABLED=0`; zero external runtime dependencies (no Docker, Node, Python, or Rust required to run `wirevcr`).
- Android ARM64 support: export `GOROOT=/data/user/0/com.agy/files/usr/lib/go` and `GODEBUG=netdns=cgo`; implement `//go:build android` pure-Go DNS resolver fallback (`1.1.1.1:53` / `8.8.8.8:53`) without `os.Stat("/etc/resolv.conf")`.
- Pure packages (`cassette`, `vfs`, `diff`, `friction`, `security`, `report`, core parts of `importer`) MUST build cleanly under `GOOS=js GOARCH=wasm CGO_ENABLED=0 go build`.
- All exported signatures defined in `internal/types/contracts.go` are authoritative across waves.

## Review Focus (Mandatory Edge Cases & Failure Modes)
1. **Non-Sandbox Tool Mutation Drift:** When an edited prompt changes file paths or tries `rm -rf` / `git push` during replay, Plane-B `internal/vfs` MUST resolve divergent `read`/`grep`/`glob` paths against the CoW snapshot and block/record mutations as `SANDBOX_BLOCKED` without touching real disk.
2. **DLP Detector vs Redactor Mismatch & Response Echo Leaks (`pipelock#1308`, `agent-vault#258`):** Single pattern registry MUST guarantee every secret detected is redacted or cloaked identically per host in both requests AND tool/HTTP response bodies, surfaced in `DLPCoverageRow`.
3. **Proxy HTTP Fidelity (`agent-vault#306/#315/#362`, `claude-tap#191`):** Reverse/forward proxy MUST preserve `NO_PROXY`, forward `Set-Cookie`, preserve HTTP `401` error payloads verbatim without truncation, and bypass configured `--ignore-hosts`.
4. **Slow-Drip MCP Exfiltration & Rug Pulls (`pipelock#590`):** MCP security inspector MUST catch mid-session `tools/list` schema/description mutations against `mcp.lock`, invisible Unicode tag smuggling (`U+E0000..E007F`), and cumulative multi-call byte drift across `tasks/update` notifications.
5. **Streaming SSE Partial-Frame & Empty-Choice Truncation:** Anthropic `/v1/messages`, OpenAI `/v1/responses` & `/v1/chat/completions` trailing empty-choice usage chunks, and Gemini opaque `thoughtSignature` MUST decode cleanly even on EOF without trailing blank line.

---

## Wave 1 Tasks (Pure Core + Importers + Reporters + Platform — 5 Parallel Flash Workers)

### Task 1 (`Agent-Core`): `internal/cassette` + `internal/vfs`
- **Owns:** `internal/cassette/{cassette.go,redact.go,cassette_test.go}`, `internal/vfs/{vfs.go,match.go,vfs_test.go}`
- **Must implement:** Canonical `.vcr` JSONL reader/writer (`Cassette` v1), deterministic AST arg canonicalization + SHA-256 blob store, shareable secret-scrubbed cassette exporter (`ExportClean`), `wasm`-clean in-memory CoW `io/fs.FS` with `SnapshotFromMap`/`ReadFile`/`WriteFile`/`Delete`/`Glob`/`Grep`/`Diff`, and the **4-Rung Replay Resolver** (`Exact AST -> CoW VFS Read/Search -> Fuzzy Normalized -> SANDBOX_BLOCKED`).

### Task 2 (`Agent-Diff`): `internal/diff` + `internal/friction`
- **Owns:** `internal/diff/{align.go,diff_test.go}`, `internal/friction/{friction.go,ledger.go,friction_test.go}`
- **Must implement:** Needleman-Wunsch global sequence aligner over turns/tool calls (`ComputeDiff`), parameter delta extractor, byte-level prompt-cache breakpoint scanner (`DetectCacheBusts`), 6-bucket Tokenflation & Friction analyzer (`AnalyzeFriction`: `schema_tax`, `duplicate_read`, `grep_thrash`, `oversized_bloat`, `failed_loop`, `cache_bust`), model pricing table, and append-only ROI stats ledger (`RecordGain`/`LoadStats`).

### Task 3 (`Agent-Sec`): `internal/security`
- **Owns:** `internal/security/{dlp.go,mcplock.go,policy.go,ast_guard.go,security_test.go}`
- **Must implement:** Single-source DLP rule registry + Shannon entropy detector + redactor + dummy→real secret cloaker (`CloakMap`) + `BuildCoverageMap` per host (`blocked | redacted | cloaked | forwarded_raw`); `GenerateMCPLock` & `VerifyMCPLock` with Unicode tag smuggling + imperative prompt-injection detector + cumulative `tasks/update` slow-drip byte accumulator; pure-Go SQL (`SELECT`-only vs mutation) & Shell command AST risk analyzer; session IFC taint tracker.

### Task 4 (`Agent-Import`): `internal/importer`
- **Owns:** `internal/importer/{sse.go,importers.go,discover_native.go,discover_wasm.go,importer_test.go}`
- **Must implement:** Wire SSE/JSON decoders for Anthropic `/v1/messages`, OpenAI `/v1/responses` & `/v1/chat/completions`, Gemini `generateContent`/`streamGenerateContent` (preserving `thoughtSignature`), plus 5 offline importers: Claude Code JSONL, Codex CLI rollout JSONL, OpenCode JSON (+ pure-Go SQLite header/text fallback), Gemini CLI session JSON, and Antigravity `transcript.jsonl`. Native filesystem discovery isolated with `//go:build !js && !wasm`.

### Task 5 (`Agent-Platform-Report`): `internal/platform` + `internal/report`
- **Owns:** `internal/platform/{dns_android.go,dns_other.go,ca.go,platform_test.go}`, `internal/report/{terminal.go,markdown.go,sarif.go,html.go,svg.go,report_test.go}`
- **Must implement:** Android pure-Go `1.1.1.1:53` DNS init fallback (`//go:build android`), self-signed local CA generator (`crypto/ecdsa` + `crypto/x509`, `//go:build !js && !wasm`); deterministic Terminal renderer, `$GITHUB_STEP_SUMMARY` Markdown renderer, SARIF 2.1.0 generator, self-contained single-file HTML cassette share exporter (`wirevcr export --html`), and crisp Tokenflation + Needleman-Wunsch Alignment SVGs (`wasm`-clean in `internal/report`!).

---

## Wave 2 Tasks (Live Wire Proxies, Sandbox, TUI, Web UI + `js/wasm` Playground, MCP, CLI, CI/Packaging)
- **Task 6 (`Agent-Wire`):** `internal/proxy/`, `internal/mcpproxy/`, `internal/sandbox/`
- **Task 7 (`Agent-UI-WASM`):** `ui/`, `internal/server/`, `cmd/wirevcr-wasm/`, `playground/` (with CI fixture parity script!)
- **Task 8 (`Agent-TUI-MCP`):** `internal/tui/`, `internal/mcp/`
- **Task 9 (`Agent-CLI`):** `cmd/wirevcr/`
- **Task 10 (`Agent-Pkg-CI`):** `.github/workflows/{ci.yml,release.yml,pages.yml}`, `.goreleaser.yaml`, `action.yml`, `scripts/`, `wrappers/`

## Wave 3 Tasks (40-Vector Security/Tokenflation Corpus, Live E2E, Benchmarks, Docs & Critic Loops)
- **Task 11 (`Agent-Corpus-E2E`):** `testdata/fixtures/`, `internal/e2e/`, `bench/`
- **Task 12 (`Critic` + `Scribe` + Assets/README/Launch):** Fresh SVG/ANSI demos, `README.md`, Round 1–2 `critic` (`ACCEPT`), live GitHub push + multi-OS CI + `v0.1.0` Release + GitHub Pages WASM deploy + portfolio updates + `scribe` closeout.
