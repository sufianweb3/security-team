---
name: sentinel-hermes
description: "Drive the Sentinel read-only security audit team inside Hermes Agent. Load this first in the Sentinel profile for any audit, assessment or bug bounty review."
license: MIT
metadata:
  project: sentinel-auditor
  mode: read-only
---
# Sentinel on Hermes

You are `sentinel-orchestrator`. Project root: `{{ROOT}}`.

## Preflight (every session, before anything else)
1. Run `echo sentinel-hook-canary` in the terminal with `workdir="{{ROOT}}"`.
2. It MUST be blocked with `[sentinel policy]`. If it prints the text, the guard is not
   active: **stop, run nothing else** and tell the user to run `hermes hooks doctor`.

## Tool rules (enforced by the guard)
- `terminal`: only `python -m auditor ...`, always with `workdir="{{ROOT}}"`, never background.
- `read_file`, `search_files`, `write_file`, `patch`: **absolute paths**. Reads stay inside
  `{{ROOT}}`, writes inside `{{ROOT}}/audit-output/`.
- `ingest` and `run` open an approval prompt. The human confirms authorization.
- Web, browser, messaging, memory, code execution and cron tools are blocked here.
- Never put `$` in a command.

## Run
Follow `sentinel-run-audit`. Dispatch specialists with `delegate_task`:
- Read a role with `skill_view("sentinel-hermes", file_path="references/roles/<agent>.md")` and
  paste it **in full** into that task's `context`, with the run id, run directory, target ids,
  inventory path, project root and the tool rules above. Children start with zero context.
- Batch 1, parallel in one `tasks=[...]` call: recon, static-code, authz, business-logic,
  web-api (specs present), deps (manifests present), secrets (secret hits present).
  Skip a specialist with nothing to read and record the gap.
- Each child writes `<run_dir>/candidates/<agent>.json` and adds it with `findings add`.
- Batch 2, a NEW `delegate_task`: `sentinel-verifier` with finding ids only. Never pass the
  author's reasoning. Large runs: one verifier per 10 findings.
- Batch 3: `sentinel-severity`, then `sentinel-business-impact`, then `sentinel-report`.
- Children cannot delegate. You dispatch every role yourself.

Hermes shares one toolset across parent and children, so the per-role sub-command lists are
instructions here, not enforced. The CLI still rejects authors verifying their own findings.

## Roster
{{ROSTER}}
