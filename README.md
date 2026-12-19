# BrandoSprintLab — Dark Factory result

Team: BrandoSprintLab (solo). Track: Exposure, stage 1.

**Stage 1 Complete & Harness-Verified (`--mode isolated`), claimed stage 1.**
Clean-container build/serve and the isolated stage-1 harness run pass in
GitHub Actions:
https://github.com/BrandoJothehurdler/lights-out-factory/actions/runs/50456153741
(`stage 1: pass`, `claimed stage: 1 on the shipped checks`; the stage-2 line
failing is the expected overshoot probe — only stage 1 is claimed.)

Copyright (c) 2026 Brando (BrandoSprintLab). All rights reserved — see `LICENSE`.

How to read this repository:
- `FACTORY.md` — how the factory is built, what it costs, how it catches bad work.
- `mandates/` — one generic mandate per seat (Planner, Builder, Checker).
- `room.json` — the BAND room record, downloaded unchanged from the Band console
  (full room transcript).
- `usage.json` — seat harness/model report (see the note inside; token counts
  are not available from the harness usage tool for this harness).
- `stage-1/` — the complete stage-1 service: `Dockerfile`, `RUN.md`, source.
- `.github/workflows/harness.yml` — CI that runs the offline harness check and
  the isolated stage-1 harness run on every push.

## Auditor's Map

| Rubric criterion | Where the evidence lives |
| --- | --- |
| Factory (25%) — generic, effective, reusable | `mandates/planner.md`, `mandates/builder.md`, `mandates/checker.md`: generic mandates (no track vocabulary), each starting with `Harness:` / `Model:` lines. `FACTORY.md`: design choices, seat-form disclosure (BAND remote agents via Agent API, each seat a separate Muse subagent context — not Band Desktop), costs, failure handling. |
| Exposure score (30%) — the stage-1 service | `stage-1/app.py`: Python standard-library-only service, fsync state JSON, global lock, idempotency with refusal replay, net-benefit patch planner. `stage-1/Dockerfile` + `stage-1/RUN.md`: clean-container build/serve contract. `stage-1/smoke_test.py`: 87/87 checks pass, including kill -9 restart persistence and malformed-import regressions. |
| Agent Teamwork (25%) — seats did the work together | `room.json`: full BAND room transcript. Flow: Planner posts the 11-step plan @Builder → Builder hands off to Checker three times during the build → Checker REJECTS with a real bug (malformed import accepted, summary 500 persisted across restart) → Builder reworks (deep validation + export checksum) → Checker re-verifies and PASSes. Git history mirrors the same steps, one commit per handoff stage, no amend/rebase/squash. |
| App (20%) — what the factory built | `stage-1/` is the complete service; the demo video and presentation walk the room, the rejection/rework loop, and the running service. |
| Gates / audit | Offline `harness check --track exposure` passes gates 1, 2 and the mandate half of gate 4 (seats + mandates, bidirectional @handle exchange in `room.json`, generic mandates, layout, credential scan). Gate 3 (clean-container build/serve) and the isolated stage-1 run execute in CI: `.github/workflows/harness.yml`, checks uploaded as a build artifact. `usage.json` reports harness/model honestly; no token figure is claimed. `LICENSE`: all rights reserved, viewing/running for judging only. |
