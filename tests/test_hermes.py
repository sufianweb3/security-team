"""Hermes Agent adapter: fail-closed pre_tool_call hook and profile installer."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "hermes_guard.py"
INSTALL = ROOT / "scripts" / "install_hermes.py"
AGENTS = yaml.safe_load((ROOT / "harness" / "agents.yaml").read_text(encoding="utf-8"))["agents"]


def run(tool, args, raw=None):
    payload = raw if raw is not None else json.dumps(
        {"hook_event_name": "pre_tool_call", "tool_name": tool, "tool_input": args, "cwd": str(ROOT)})
    p = subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True, text=True, cwd=str(ROOT))
    out = json.loads(p.stdout)          # always valid JSON, so fail_closed never misreads it
    return p.returncode, out.get("action", "allow")


def term(command, **extra):
    return {"command": command, "workdir": str(ROOT), **extra}


def test_auditor_command_allowed():
    assert run("terminal", term("python -m auditor status r")) == (0, "allow")


@pytest.mark.parametrize("sub", ["ingest s.yaml", "run s.yaml"])
def test_starting_an_audit_needs_human_approval(sub):
    assert run("terminal", term(f"python -m auditor {sub}")) == (0, "approve")


@pytest.mark.parametrize("args", [
    term("curl http://x"),
    term("echo sentinel-hook-canary"),
    term("python -m auditor status r && id"),
    term("python -m auditor status r", background=True),
    term("python -m auditor status r", pty=True),
    {"command": "python -m auditor status r"},
    {"command": "python -m auditor status r", "workdir": str(ROOT / "audit-output")},
    {"command": "python -m auditor status r", "workdir": "/tmp"},
])
def test_unsafe_terminal_calls_blocked(args):
    assert run("terminal", args) == (2, "block")


def test_writes_only_absolute_paths_in_audit_output():
    ok = str(ROOT / "audit-output" / "r" / "x.json")
    assert run("write_file", {"path": ok, "content": "{}"}) == (0, "allow")
    for bad in ("audit-output/r/x.json", str(ROOT / "auditor" / "x.py"), "/tmp/x",
                str(ROOT / "audit-output" / ".." / "config" / "policy.yaml")):
        assert run("write_file", {"path": bad, "content": "x"}) == (2, "block"), bad
        assert run("patch", {"path": bad, "old_string": "a", "new_string": "b"}) == (2, "block"), bad


def test_v4a_patch_paths_checked():
    bad = f"*** Begin Patch\n*** Update File: {ROOT}/config/policy.yaml\n@@\n-a\n+b\n*** End Patch"
    assert run("patch", {"patch": bad}) == (2, "block")
    # a harmless path argument must not vouch for a patch body that targets something else
    assert run("patch", {"path": str(ROOT / "audit-output" / "ok"), "patch": bad}) == (2, "block")


def test_reads_confined_to_the_project():
    assert run("read_file", {"path": str(ROOT / "README.md")}) == (0, "allow")
    assert run("search_files", {"pattern": "x", "path": str(ROOT / "targets")}) == (0, "allow")
    for bad in ("/etc/passwd", str(Path.home() / ".hermes" / "auth.json"), "README.md", str(ROOT / ".." / "x")):
        assert run("read_file", {"path": bad}) == (2, "block"), bad
    assert run("search_files", {"pattern": "x"}) == (2, "block")


@pytest.mark.parametrize("tool", ["delegate_task", "skill_view", "skills_list", "todo", "clarify"])
def test_orchestration_tools_allowed(tool):
    assert run(tool, {}) == (0, "allow")


@pytest.mark.parametrize("tool", ["web_search", "web_extract", "x_search", "browser_navigate", "execute_code",
                                  "process", "send_message", "cronjob_manage", "skill_manage", "memory",
                                  "mcp__x__y", "something_new", ""])
def test_everything_else_fails_closed(tool):
    assert run(tool, {}) == (2, "block")


def test_garbage_input_blocks():
    assert run(None, None, raw="not json") == (2, "block")


def test_installer_builds_an_isolated_profile(tmp_path):
    home = tmp_path / "profiles" / "sentinel"
    home.mkdir(parents=True)
    (home / "config.yaml").write_text("model:\n  provider: custom\n")
    for _ in range(2):   # idempotent
        subprocess.run([sys.executable, str(INSTALL), "--hermes-home", str(home)], check=True, capture_output=True)
    cfg = yaml.safe_load((home / "config.yaml").read_text())
    assert cfg["model"] == {"provider": "custom"}
    hooks = cfg["hooks"]["pre_tool_call"]
    assert len(hooks) == 1 and hooks[0]["fail_closed"] is True and "matcher" not in hooks[0]
    assert str(HOOK) in hooks[0]["command"]
    assert cfg["terminal"] == {"backend": "local", "cwd": str(ROOT)}
    assert "hooks_auto_accept" not in cfg
    assert (home / "config.yaml.before-sentinel").exists()
    skills = home / "skills" / "sentinel"
    assert not any(p.is_symlink() for p in skills.rglob("*"))
    roles = {p.stem for p in (skills / "sentinel-hermes" / "references" / "roles").glob("*.md")}
    assert roles == {a["name"] for a in AGENTS}
    for name in ("sentinel-run-audit", "sentinel-audit-desk", "sentinel-bounty-desk"):
        assert (skills / name / "SKILL.md").exists(), name
    main = (skills / "sentinel-hermes" / "SKILL.md").read_text()
    assert str(ROOT) in main and "sentinel-hook-canary" in main
    assert "{{" not in "".join(p.read_text() for p in skills.rglob("*.md"))


def test_installer_refuses_the_default_profile(tmp_path):
    home = tmp_path / ".hermes"
    home.mkdir()
    p = subprocess.run([sys.executable, str(INSTALL), "--hermes-home", str(home)], capture_output=True, text=True)
    assert p.returncode != 0 and "profile" in (p.stdout + p.stderr)
