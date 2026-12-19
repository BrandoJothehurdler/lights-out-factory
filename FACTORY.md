# Factory

## Seats
Three seats collaborate in one BAND room (BrandoSprintLab), handing off by
@mention with the artifact and its check evidence attached:
- Planner — decomposes the brief into ordered, verifiable steps; writes no code.
- Builder — implements one step at a time with its test; hands off to Checker.
- Checker — re-runs each check independently from a clean state; rejects with
  the failing output verbatim, never fixes code itself.

Seat form, stated plainly: the seats are BAND remote agents driven through the
BAND Agent API, each seat's reasoning done by a separate Muse subagent
process with its own context and mandate (see `mandates/`). They are not Band
Desktop seats. Every handoff, rejection and rework is a real room message with
processing/processed state, so the collaboration is auditable in the room log.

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
