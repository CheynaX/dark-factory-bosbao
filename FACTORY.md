# FACTORY.md — how this factory works

Draft prepared before kick-off; the submitted run starts at kick-off
(14 Dec 2026 17:00 UTC) and this file is finalised by the Integrator seat
from the room record of that run.

## Seats

Four coding-agent seats share one BAND Desktop room. Each seat has a generic
mandate file in `mandates/` (Owns / Picks up work / Passes work on /
Says no when). Task detail never goes in a mandate; it goes in the job
message posted to the room.

1. **Planner** — turns the job into ordered stages, defines "done" and the
   check that proves it for each stage.
2. **Builder** — implements one stage at a time, runs its checks, hands over
   files changed + commands run + results.
3. **Checker** — reruns every check itself from a clean copy with no outbound
   network; a pass/fail verdict always carries the evidence.
4. **Integrator** — packages the verified result (README, this file, room
   export, submission materials) and scans the package for secrets.

Handoffs are @mention messages in the room. Permission requests between
seats are approved by seats in the room, not by a human.

## Runtime and model

- Seats run on the Muse runtime inside BAND Desktop (Linux), sharing one
  runtime and one model, as the rules allow.
- Model access is through a local OpenAI-compatible router
  (FreeLLMAPI, self-hosted) serving free open-weight models. No paid
  services, no API keys in this repository; credentials stay in environment
  variables on the host.
- A local supervisor keeps the proxy, the model router, and the BAND daemon
  alive across host restarts so a run is not killed by infrastructure.

## Rehearsal evidence (before kick-off)

The factory was rehearsed on generic practice jobs before kick-off, as the
rules allow: a one-stage job and a three-stage service job, both completed
stage by stage with Checker verdicts from clean copies and no human steering
inside a stage. The submitted run itself starts at kick-off.

## Reuse disclosure

Reused earlier work, as the rules require disclosing: the self-hosted
FreeLLMAPI router setup, the host supervisor/watchdog scripts, and the seat
mandate drafts. Product code for the task is written by the seats during the
submitted run.

## Artefacts in this repository

- `mandates/` — the four generic seat mandates.
- `FACTORY.md` — this file.
- Room export of the submitted run — added by the Integrator after the run.
- Product code + run instructions — added by the seats during the run.
