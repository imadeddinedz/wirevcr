## WireVCR Trajectory Diff

**Gate:** `FAIL` | **Baseline A:** `claude-pr-baseline` | **Candidate B:** `claude-pr-edited`

**Gate Violations:**
- token delta 73.8% exceeds max 20.0%
- trajectory diverged at align index 6

### Summary & Deltas

| Metric | Value |
| --- | --- |
| First Divergence | #6 (kind=insert_b, turnA=-1 (-) vs turnB=1 (Read), reason=extra step Read inserted in edited run) |
| Similarity Score | 75.0% |
| Steps (A / B / Match / Drift / Inserted Loops) | 6 / 8 / 6 / 0 / 1 |
| Tokens (A -> B / Delta) | 7,750 -> 13,470 (`+5720` / `+73.8%`) |
| Cost (A -> B / Delta) | $0.0150 -> $0.0370 (`+$0.0220`) |
| Latency Delta | `+0 ms` |
| Friction Delta (Wasted Tok / Wasted % / Score) | `+3148` / `+23.4%` / `-29` |

### Cache-Bust Breakpoints

| Run | Turn | Component | Lost Read Tokens | Hash Change | Detail |
| --- | ---: | --- | ---: | --- | --- |
| `B` | 1 | `system_prompt` | 3,100 | `s1` -> `s2_busted` | cache read dropped 3100 -> 0 (drifted: system_prompt, prefix) |

### Needleman-Wunsch Step Alignment

| # | Kind | Run A | Run B | Similarity | Severity | Reason / Arg Deltas |
| ---: | --- | --- | --- | ---: | --- | --- |
| 0 | `MATCH` | `T0 Read:src/mod_0.go` | `T0 Read:src/mod_0.go` | 100% | `INFO` | - |
| 1 | `MATCH` | `T0 Read:src/mod_1.go` | `T0 Read:src/mod_1.go` | 100% | `INFO` | - |
| 2 | `MATCH` | `T0 Read:src/mod_2.go` | `T0 Read:src/mod_2.go` | 100% | `INFO` | - |
| 3 | `MATCH` | `T0 Read:src/mod_3.go` | `T0 Read:src/mod_3.go` | 100% | `INFO` | - |
| 4 | `MATCH` | `T0 Read:src/mod_4.go` | `T0 Read:src/mod_4.go` | 100% | `INFO` | - |
| 5 | `MATCH` | `T0 Read:src/mod_5.go` | `T0 Read:src/mod_5.go` | 100% | `INFO` | - |
| 6 | `INSERT_B` | `(gap)` | `T1 Read:src/mod_0.go` | 0% | `WARN` | extra step Read inserted in edited run |
| 7 | `INSERT_B` | `(gap)` | `T1 Bash` | 0% | `CRITICAL` | extra step Bash inserted in edited run |

