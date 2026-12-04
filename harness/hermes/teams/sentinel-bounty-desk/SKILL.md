---
name: sentinel-bounty-desk
description: "Bug Bounty Team: audit a bounty program the user chose, verify hard, and prepare drafts the user submits. Use when the target is a bug bounty or VDP program."
license: MIT
metadata:
  project: sentinel-auditor
  mode: read-only
---
# Bounty desk

Load `sentinel-hermes` first. This profile has **no web access**: program scouting happens in
your main agent. Start here once the user brings a program.

## 1. Program fit (stop early)
Get the policy text and save it to `{{ROOT}}/audit-output/intake/<program>/policy.md`.
| Check | Skip when |
|---|---|
| Source in scope | Only live-testing assets (this team is read-only) |
| Reports | Policy bans AI-assisted or scanner-based findings outright |
| Freshness | Heavily audited, unchanged code |
| Edge | Stack outside what the team reads well |

Prefer: recently changed code, new programs, access control and money-flow logic, contracts.

## 2. Scope
`authorization.basis: bug_bounty_program` with `policy_file`, pinned commit, in-scope and
excluded classes copied verbatim, `business_context` from the program severity table.
`status: authorized` only after the user confirms they read the policy.

## 3. Hunt
Follow `sentinel-run-audit`. Spend the budget on authz, business logic and data flow:
pattern-tool hits are what everyone else submits.

## 4. Submission filter (all must hold)
- verified `confirmed_static` or `strongly_supported` by the verifier
- in scope, class not excluded, severity at or above the program's paid floor
- checked against known issues, prior audits and recent commits (say so if not possible)
- the user reproduced it themselves where the program allows, and rewrote the report in
  their own words

Drafts are in `<run_dir>/bounty/`. You never submit, message the program or promise rewards.

## 5. Track
Append one line per program to `{{ROOT}}/audit-output/bounty-log.md`: program, commit,
findings drafted, submitted (user says), outcome. Read it before choosing the next one.
