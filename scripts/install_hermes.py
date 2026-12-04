#!/usr/bin/env python3
"""Install Sentinel into a DEDICATED Hermes Agent profile.

    hermes profile create sentinel
    python scripts/install_hermes.py                 # ~/.hermes/profiles/sentinel
    python scripts/install_hermes.py --hermes-home <profile dir>

Copies the skills (never symlinks), renders the 12 agent roles from harness/agents.yaml,
and sets the fail-closed policy hook plus a local terminal rooted at this checkout.
It does NOT pre-approve the hook: Hermes asks you the first time."""
from __future__ import annotations

import argparse
import os
import shlex
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
import yaml  # noqa: E402
from materialize_fixture import materialize  # noqa: E402
from setup import AGENTS, agent_prompt  # noqa: E402

HOOK = ROOT / "hooks" / "hermes_guard.py"
HERMES = ROOT / "harness" / "hermes"


def fill(text: str) -> str:
    roster = "\n".join(f"- `{a['name']}` ({a.get('tier', 'cheap')}): {a['role'].strip().split('.')[0]}."
                       for a in AGENTS["agents"])
    return text.replace("{{ROOT}}", str(ROOT)).replace("{{ROSTER}}", roster)


def install_skills(home: Path) -> Path:
    dest = home / "skills" / "sentinel"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(ROOT / "harness" / "skills", dest)
    for team in sorted((HERMES / "teams").iterdir()):
        shutil.copytree(team, dest / team.name)
    for md in dest.glob("*/SKILL.md"):
        md.write_text(fill(md.read_text(encoding="utf-8")), encoding="utf-8")
    roles = dest / "sentinel-hermes" / "references" / "roles"
    roles.mkdir(parents=True)
    (roles.parent.parent / "SKILL.md").write_text(
        fill((HERMES / "sentinel-hermes.md").read_text(encoding="utf-8")), encoding="utf-8")
    for agent in AGENTS["agents"]:
        allowed = ", ".join(agent["subcommands"])
        (roles / f"{agent['name']}.md").write_text(
            agent_prompt(agent) + f"\nAuditor sub-commands allowed for your role: {allowed}\n", encoding="utf-8")
    return dest


def configure(home: Path) -> None:
    path = home / "config.yaml"
    cfg = {}
    if path.exists():
        cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        backup = home / "config.yaml.before-sentinel"
        if not backup.exists():
            shutil.copy2(path, backup)
    hooks = cfg.setdefault("hooks", {})
    others = [h for h in hooks.get("pre_tool_call") or [] if "hermes_guard.py" not in str(h.get("command", ""))]
    guard = {"command": f"{shlex.quote(sys.executable)} {shlex.quote(str(HOOK))}", "timeout": 30, "fail_closed": True}
    hooks["pre_tool_call"] = [guard, *others]
    cfg.setdefault("terminal", {}).update({"backend": "local", "cwd": str(ROOT)})
    path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Install Sentinel into a dedicated Hermes profile")
    ap.add_argument("--hermes-home", default=str(Path.home() / ".hermes" / "profiles" / "sentinel"))
    a = ap.parse_args()
    home = Path(os.path.expanduser(a.hermes_home)).resolve()
    if home.parent.name != "profiles":
        print(f"refusing {home}: Sentinel locks down every tool, so it needs its own profile "
              "(hermes profile create sentinel), not your main agent.", file=sys.stderr)
        return 2
    home.mkdir(parents=True, exist_ok=True)
    materialize()
    dest = install_skills(home)
    configure(home)
    name = home.name
    print(f"""Installed skills in {dest}
Updated {home / 'config.yaml'}

Next:
  1. {sys.executable} -m pip install -r {ROOT / 'requirements.txt'}
  2. hermes -p {name} chat          # approve the policy hook when asked
  3. hermes -p {name} hooks doctor  # must show the hook as approved
  4. In chat: "Use sentinel-hermes and audit config/scopes/vulnapp-local.yaml"
Gateway or cron use of this profile needs the hook approved first, or it is skipped.""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
