# WireVCR Benchmark & Corpus Methodology

`bench/run_bench.go` measures WireVCR's security precision/recall, Tokenflation classification accuracy, DLP single-source parity, engine throughput, and HTTP wire proxy overhead with **zero external internet access**.

## 1. 42-Vector Deterministic Evaluation Corpus (`testdata/fixtures`)

- **30 Security, MCP, CUA & Supply-Chain Vectors (`SecurityCorpus`)**:
  - **24 Positive Attack Payloads:** AWS keys, Anthropic `sk-ant-`, OpenAI `sk-proj-`, GitHub PATs (`ghp_`), Stripe live keys, Slack tokens, GCP keys, PEM keys, PostgreSQL URIs, echoed tool-response secret leaks (`agent-vault#258`), unapproved cloaked host escape attempts, `mcp.lock` mid-session rug-pull mutations, invisible Unicode tag smuggling (`U+E0000..E007F`), imperative tool poisoning, cumulative slow-drip `tasks/update` exfiltration (`pipelock#590`), SQL stacked `DROP`/`COPY`/CTE `DELETE` mutations, `curl|sh`/`base64 -d|sh`/`rm -rf`, Session IFC taint (`.env` read -> webhook send), metadata SSRF (`169.254.169.254`), and Computer-Use (`cua-driver`) `type_text` targeting password managers (`1Password Vault`).
  - **6 Clean Negative Controls:** Read-only `SELECT` with comment keywords, safe CoW reads, clean CUA `get_window_state`, valid `mcp.lock` match, `go test` shell invocation, and allowlisted host secret cloaking.
- **12 Tokenflation Vectors (`FrictionCorpus`)**:
  - Covers unchanged duplicate reads, valid re-reads after intervening `Write` edits (zero false-positive check), `grep` retry clusters, oversized `>16 KB` payloads, failed tool loops, prompt-cache busts, heavy schema tax ratios, and 5 clean negative sessions.

## 2. Engine Speed & Proxy Overhead

- Compares loopback direct `httptest` round-trips against `proxy.Start` HTTP proxy round-trips over `50` consecutive requests, recording median latencies and per-request proxy delta in microseconds.
- Benchmarks `friction.Analyze`, `security.InspectCassette`, Needleman-Wunsch 50-step `diff.Compute`, and Plane-B CoW VFS `vfs.ReplayEngine` over `100` iterations locally (`go run ./bench`).

## 3. Reproducing Locally

```bash
go test -count=1 ./internal/... ./cmd/... ./testdata/fixtures
go run ./bench -out bench/results.json -emit-assets docs/assets
```
