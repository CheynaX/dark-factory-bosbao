# Dark Factory — BosBao

Submission repository for the Dark Factory Hackathon (Starfield Labs × BAND),
team **BosBao** (solo).

## What was built

An HTTP service that tracks which software a fleet runs, which advisories it
is exposed to, and which upgrades to make each day. Four stages, each a
complete, buildable service in its own folder: `stage-1/` … `stage-4/`.

## How to run

Each stage folder is self-contained. From the repo root:

```sh
cd stage-4
PORT=8000 python3 app.py
```

or, with Docker:

```sh
docker build -t exposure-stage4 ./stage-4
docker run -p 8000:8000 -e PORT=8000 exposure-stage4
```

Use `stage-1/`, `stage-2/` or `stage-3/` for the earlier stages. Each folder
has its own `RUN.md` and `Dockerfile`.

## The factory

Four coding-agent seats work together in one BAND Desktop room, each with its
own generic mandate:

| Seat | Mandate |
| --- | --- |
| Planner | [mandates/planner.md](mandates/planner.md) |
| Builder | [mandates/builder.md](mandates/builder.md) |
| Checker | [mandates/checker.md](mandates/checker.md) |
| Integrator | [mandates/integrator.md](mandates/integrator.md) |

How the factory is built and run: [FACTORY.md](FACTORY.md).

## Licence

MIT — see [LICENSE](LICENSE).
