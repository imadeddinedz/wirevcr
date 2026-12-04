# AGENTS.md — wirevcr

## Team
- lead: reads `team/lessons.md` first, splits briefs (owns / must not touch / done means)
- workers: own disjoint files, run real proof commands
- critic (`critic` agent): read-only reviewer, re-runs proof commands, `ACCEPT` or `REJECT` + `LESSON:`
- scribe (`scribe` agent): updates `team/lessons.md` and `team/changelog.md` only

## Proof commands
- go test -count=1 ./internal/... ./cmd/...

## Done means
- Proof commands executed cleanly AFTER final edit; last 15 lines observed
- Anything not verified stated as "not verified"

## Memory & Guardrails
- Never edit `evals/` or rewrite historical `team/scoreboard.md` rows
- Never touch `.env*` or loosen assertions to pass tests
