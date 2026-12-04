#!/usr/bin/env python3
"""Hermes Agent pre_tool_call guard for the dedicated Sentinel profile.

Input : Hermes shell-hook JSON on stdin ({"tool_name": ..., "tool_input": {...}}).
Output: always one JSON object on stdout.
          {}                                allow
          {"action": "approve", ...}        escalate to the human approval gate
          {"action": "block", ...} + exit 2 deny
FAIL CLOSED: unknown tools, bad input and internal errors are denied. Configure the hook
with `fail_closed: true` and NO matcher so every tool call passes through it.

Stricter than the other harness hook on purpose: Hermes has a host-wide file tool and a
sticky terminal, so reads are confined to the project, paths must be absolute and every
command must name the project root as its working directory (nothing else can shadow the
`auditor` package)."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["SENTINEL_ROOT"] = str(ROOT)

ORCHESTRATION = {"delegate_task", "skill_view", "skills_list", "todo", "clarify"}
NEEDS_APPROVAL = {"ingest", "run"}          # starting an audit = a human confirms authorization
V4A_FILE = re.compile(r"^\*\*\* (?:Update|Add|Delete) File: (.+)$")
V4A_MOVE = re.compile(r"^\*\*\* Move(?: File:| to:) (.+)$")
V4A_MARKERS = {"*** Begin Patch", "*** End Patch", "*** End of File"}


class Deny(Exception):
    pass


def _log(decision: str, tool: str, reason: str) -> None:
    try:
        from auditor import audit_log
        audit_log.append(ROOT / "audit-output" / "_policy" / "decisions.jsonl", "policy.hook", "hermes",
                         {"tool": tool, "reason": reason}, decision)
    except Exception:
        pass  # logging must never turn a deny into an allow


def _absolute(path: object) -> str:
    if not isinstance(path, str) or not os.path.isabs(path):
        raise Deny(f"an absolute path is required, got {path!r}")
    return path


def check_read(path: object) -> None:
    from auditor.policy import check_read_path
    p = _absolute(path)
    real = Path(os.path.realpath(p))
    if real != ROOT and ROOT not in real.parents:
        raise Deny(f"reads are confined to the Sentinel project: {p}")
    d = check_read_path(p)
    if not d.allow:
        raise Deny(d.reason)


def check_write(path: object) -> None:
    from auditor.policy import check_write_path
    d = check_write_path(_absolute(path))
    if not d.allow:
        raise Deny(d.reason)


def patch_targets(body: str) -> list[str]:
    paths: list[str] = []
    for line in body.splitlines():
        if not line.startswith("*** ") or line.strip() in V4A_MARKERS:
            continue
        if m := V4A_FILE.match(line):
            paths.append(m.group(1).strip())
        elif m := V4A_MOVE.match(line):
            paths += [x.strip() for x in m.group(1).split("->")]
        else:
            raise Deny(f"unrecognized patch directive: {line!r}")
    if not paths:
        raise Deny("patch body names no file")
    return paths


def decide(tool: str, args: dict) -> dict:
    from auditor.policy import check_command
    if tool in ORCHESTRATION:
        return {}
    if tool == "terminal":
        if args.get("background") or args.get("pty"):
            raise Deny("background and pty commands are not allowed")
        workdir = args.get("workdir")
        if not isinstance(workdir, str) or Path(os.path.realpath(workdir)) != ROOT:
            raise Deny(f"every command must set workdir to {ROOT}")
        command = str(args.get("command") or "")
        d = check_command(command)
        if not d.allow:
            raise Deny(d.reason)
        if command.split()[3] in NEEDS_APPROVAL:
            return {"action": "approve", "rule_key": "sentinel:start-audit",
                    "message": f"Start an audit? Confirm you are authorized for every target in: {command}"}
        return {}
    if tool in ("read_file", "search_files"):
        check_read(args.get("path"))
        return {}
    if tool in ("write_file", "patch"):
        body = args.get("patch")
        paths = patch_targets(str(body)) if body else []
        if args.get("path") or not paths:
            paths.append(args.get("path"))
        for p in paths:
            check_write(p)
        return {}
    raise Deny(f"tool {tool!r} is disabled in the Sentinel profile (fail closed)")


def main() -> int:
    tool = "?"
    try:
        event = json.loads(sys.stdin.read())
        tool = str(event.get("tool_name") or "")
        args = event.get("tool_input") or {}
        if not tool or not isinstance(args, dict):
            raise Deny("missing tool name or arguments")
        result = decide(tool, args)
    except Exception as exc:  # any failure => deny
        reason = str(exc) if isinstance(exc, Deny) else f"policy guard error: {type(exc).__name__}"
        _log("deny", tool, reason)
        print(json.dumps({"action": "block", "message": f"[sentinel policy] BLOCKED {tool}: {reason}"}))
        return 2
    _log(result.get("action", "allow"), tool, "hermes")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
