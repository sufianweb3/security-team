---
name: sentinel-audit-desk
description: "Hacker Team: on-demand defensive audit of a client's assets from a link, ending in a client-ready report. Use when the user sends a repository, site or API link to audit."
license: MIT
metadata:
  project: sentinel-auditor
  mode: read-only
---
# Audit desk (on demand)

Load `sentinel-hermes` first. Project root: `{{ROOT}}`.

## 1. Authorization gate
Ask which applies and get the evidence:
| Basis | Evidence |
|---|---|
| Own asset | User states ownership |
| Client | Written authorization naming assets and dates |
| Bounty program | Policy URL plus the policy text (use `sentinel-bounty-desk`) |

No evidence: do not scan. Offer a one-page authorization request: assets, dates, read-only
method, contact, signature. A public link alone is never authorization.

## 2. Intake
- Repository: URL plus full **commit SHA** (ask for it) or a local copy.
- Web or API: hosts listed in the authorization. Passive GET/HEAD only.
- Business context if the client gives it: asset tiers, data types, production or not.
- Write the scope to `{{ROOT}}/audit-output/intake/<id>/scope.yaml`, based on
  `config/scopes/`. Keep `authorization.status: unconfirmed` until the user confirms.

## 3. Audit
Follow `sentinel-run-audit` end to end. Verification is never skipped.

## 4. Deliverables
In `<run_dir>/`: `report.html`, `report.md`, `report.json`. Add
`<run_dir>/deliverables/executive-summary.md` (one page):
- verdict, counts by zone, top 3 verified risks in plain language, fix order
- **coverage and limitations**, copied from the report, including tools that were missing
- what this is: read-only static and passive review. Never call it a penetration test.
- offer: re-audit of the fixed commit

Use only numbers present in the report. Only verified findings go in the summary. The user
reviews and sends it; you never contact the client.
