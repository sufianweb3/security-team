# Sentinel on Hermes Agent

Sentinel runs in its **own Hermes profile**, because the guard disables web, browser,
messaging, memory and code tools.

## Setup
```bash
git clone https://github.com/sufianweb3/security-team && cd security-team
hermes profile create sentinel
python3 -m pip install -r requirements.txt
python3 scripts/install_hermes.py
hermes -p sentinel chat          # approve the policy hook when asked
hermes -p sentinel hooks doctor  # hook must show as approved
```

`python` or `python3` in the Hermes terminal must be the interpreter with the requirements.

## Use
| Team | Say |
|---|---|
| Hacker Team (on demand) | `Use sentinel-audit-desk on <repo URL> at commit <SHA>` |
| Bug Bounty Team | `Use sentinel-bounty-desk for <program>`, then paste the policy |
| Demo | `Use sentinel-hermes and audit config/scopes/vulnapp-local.yaml` |

## What the guard enforces
| Control | Behavior |
|---|---|
| Terminal | Only `python -m auditor`, `workdir` pinned to the checkout, no background |
| Files | Absolute paths; reads inside the checkout, writes inside `audit-output/` |
| Start of audit | `ingest` and `run` go to Hermes' human approval prompt |
| Other tools | Denied, except delegation, skills, todo and clarify |

## Limits
- Hermes skips shell hooks that were never approved. **Gateway, cron and Telegram use needs
  the hook approved first.** `sentinel-hermes` runs a canary command and stops if it is not blocked.
- `--yolo` or disabled approvals can bypass the audit-start prompt. Do not use them here.
- All delegated agents share one toolset, so per-role sub-command limits are instructions.
- The local terminal backend runs on the host. Use a disposable VM or container for
  untrusted client code.
- Tested against the Hermes source and by unit tests of the hook protocol, not inside a
  running Hermes.
