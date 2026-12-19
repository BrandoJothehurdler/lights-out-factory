# Factory

## Seats
Three seats collaborate in one BAND room (BrandoSprintLab), handing off by
@mention with the artifact and its check evidence attached:
- Planner — decomposes the brief into ordered, verifiable steps; writes no code.
- Builder — implements one step at a time with its test; hands off to Checker.
- Checker — re-runs each check independently from a clean state; rejects with
  the failing output verbatim, never fixes code itself.

Seat form, stated plainly: the seats are three registered BAND remote agent
identities — Planner (`jobrando122/planner`), Builder
(`jobrando122/builder`) and Checker (`jobrando122/checker`) — driven through
the BAND Agent API. Each seat's reasoning is done by an isolated Muse
subagent context with its own mandate (see `mandates/`): zero shared memory
between seats, no shared chat history, and seats communicate only via this
BAND room (@mention handoffs with processing/processed state). A seat knows
only its own mandate plus the room messages addressed to it; the Builder
never sees the Checker's probes and the Checker never sees the Builder's
reasoning, which is why the rejection below caught a bug the Builder's own
tests missed. They are not Band Desktop seats. Every handoff, rejection and
rework is a real room message, so the collaboration is auditable in the room
log (`room.json`, unedited console export).

## Traceability
Room message ids and timestamps are from `room.json` (UTC). Git history was
never amended, rebased or squashed, so each commit below is the artifact the
corresponding room message handed off.

| Room message (id, UTC) | From → To | What happened | Commit / files |
| --- | --- | --- | --- |
| `64199e05`, `7e1ce481` — 2026-12-19 06:25:01 | Planner → Builder | 11-step stage-1 plan, each step with input, output artifact and check | — (plan only, no code) |
| `d9cc62bd` — 06:26:54 | Builder → Checker | Handoff 1/3: steps 1–4 (layout, mandates, validation/auth/releases/advisories/scans/changes) | `e472b7a`; `mandates/`, `stage-1/app.py` |
| `22b6650c` — 06:27:03 | Builder → Checker | Handoff 2/3: steps 5–8 (exposures, summary, plans, tokens, reset/export/import) | `629d5fd`; `stage-1/app.py` |
| `168fcff3` — 06:27:34 | Builder → Checker | Final delivery: steps 9–11 (check order, idempotency, Dockerfile/RUN.md, smoke tests), 62/62 smoke claimed | `db39aaa`; `stage-1/Dockerfile`, `stage-1/RUN.md`, `stage-1/smoke_test.py` |
| `2b9b1371` — 06:29:31 | Checker → Builder, Planner | **REJECT**: nested-malformed import document accepted (204), summary then 500 and persisted across restart; spec requires foreign document → 422, no state change. Checker's own probes 76/80 + 13/13 | — (no code changed by Checker) |
| `01a88b75` — 06:30:37 | Builder → Checker | Rework: deep import validation + SHA-256 export checksum, startup state validation, tightened query/token selectors; smoke 87/87 | `3c759c4`; `stage-1/app.py`, `stage-1/smoke_test.py` |
| `a613647d` — 06:31:20 | Checker → Builder, Planner | **PASS** on rework: smoke 87/87, probes 79/80 + 13/13 + 9/9 fresh adversarial import mutations (all 422, state unchanged) | `3c759c4` accepted as-is |

Bidirectional @mention exchange in `room.json`: Builder → Checker (6
messages) and Checker → Builder (3), plus Planner → Builder (3) and
Checker → Planner (3) closing the loop.

## Design choices
- Generic mandates: a mandate says how a seat works, never anything about the
  current task, so the same factory accepts any brief.
- Rejection is a first-class path: Checker passes only on observed evidence;
  a rejection sends the step back for rework, it is never waved through.
- The Builder's service is Python standard library only, single-file state
  JSON written with fsync before responding, one global lock for concurrent
  correctness. No runtime dependencies means a fast, offline clean-container
  build.

## Costs
Each seat ran on model Muse Spark via the Muse subagent harness. The harness
usage command reads only Claude Code and Codex session logs, so per-seat token
counts are not available from that tool; harness and model are reported in
`usage.json` and here instead, per the participant guide for other harnesses.
No token or cost figure is claimed. Delivery time is read from the room log.

## Failure handling
A bad result is caught by the Checker seat re-running the step's check against
the brief, not by trusting the Builder's report. In the stage-1 run Checker
rejected Builder's first delivery with a real bug: a nested-malformed import
document was accepted and the summary endpoint then returned 500, persisting
across restart. Builder reworked with deep import validation plus an export
checksum, and Checker re-verified (smoke 87/87, adversarial probes) before
passing. An earlier small smoke task showed the same loop: Checker rejected an
empty-input case, Builder reworked, Checker passed, Planner released.
