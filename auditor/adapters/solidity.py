"""Builtin Solidity checks (`builtin-solidity`). Pattern-level leads for the reasoning
agents, not verdicts: every hit is `potential`. Reads source only; never compiles."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator, NamedTuple

from . import base_finding, read_lines

VENDORED = {"node_modules", "forge-std", "openzeppelin-contracts", "openzeppelin-contracts-upgradeable", "solmate"}
NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
FUNCTION = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
GUARD_MODIFIER = re.compile(r"\b(only\w+|auth\w*|restricted|requiresAuth|initializer|reinitializer)\b")
SENDER_CHECK = re.compile(r"\b(require|if|assert)\s*\([^;{]*msg\.sender|\b_check\w*(Owner|Role)\s*\(")

RULES = {
    "sol-tx-origin": ("tx-origin-authorization", "CWE-284", "high", "Authorization uses tx.origin",
                      "A contract the owner calls can pass this check on the owner's behalf.",
                      "Authorize with msg.sender."),
    "sol-delegatecall": ("untrusted-delegatecall", "CWE-829", "high", "delegatecall to a caller-supplied address",
                         "If a caller controls the target, it can rewrite this contract's storage.",
                         "Restrict who can call it and allowlist implementation addresses."),
    "sol-unchecked-call": ("unchecked-call-return", "CWE-252", "medium", "Low-level call return value ignored",
                           "A failed transfer or call is treated as success.",
                           "Check the returned boolean or use a checked helper."),
    "sol-selfdestruct": ("unprotected-selfdestruct", "CWE-284", "high", "selfdestruct without a visible access check",
                         "Anyone able to reach it can force out the balance.",
                         "Remove selfdestruct or require an authorized role."),
    "sol-weak-randomness": ("weak-randomness", "CWE-338", "medium", "Randomness derived from block values",
                            "Block producers and callers can predict or influence the result.",
                            "Use a verifiable randomness source or commit-reveal."),
    "sol-open-initializer": ("unprotected-initializer", "CWE-665", "high", "Initializer without a one-time guard",
                             "It may be callable again, or by anyone, to take over the contract.",
                             "Add the initializer modifier and disable initializers on implementations."),
    "sol-ecrecover-zero": ("signature-validation", "CWE-347", "medium", "ecrecover result not checked for address(0)",
                           "An invalid signature recovers to address(0) and may be accepted.",
                           "Reject address(0) or use a vetted signature library."),
    "sol-spot-price": ("price-oracle-manipulation", "CWE-807", "high", "Price computed from spot pool state",
                       "Spot reserves can be moved within one transaction.",
                       "Use a manipulation-resistant oracle or a time-weighted price."),
}


class Function(NamedTuple):
    name: str
    params: str
    header: str
    body: str
    start: int      # offset of the body in the file


def blank_noise(src: str) -> str:
    """Replace comments and string contents with spaces, keeping offsets and line numbers."""
    return NOISE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), src)


def functions(code: str) -> Iterator[Function]:
    for m in FUNCTION.finditer(code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            i += 1
        yield Function(m.group(1), m.group(2), m.group(3), code[m.end():i - 1], m.end())


def hits(code: str) -> Iterator[tuple[str, int]]:
    """Yield (rule id, offset) pairs."""
    for m in re.finditer(r"([\w.]+)\s*[!=]=\s*tx\.origin|tx\.origin\s*[!=]=\s*([\w.]+)", code):
        if "msg.sender" not in (m.group(1), m.group(2)):       # EOA-only check is not authorization
            yield "sol-tx-origin", m.start()
    for m in re.finditer(r"[^\n;{}]*(?:block\.(?:timestamp|prevrandao|difficulty|number)|blockhash\()[^\n;{}]*", code):
        if "%" in m.group(0) or "keccak256" in m.group(0):
            yield "sol-weak-randomness", m.start()
    for fn in functions(code):
        external = not re.search(r"\b(internal|private)\b", fn.header)
        guarded = bool(GUARD_MODIFIER.search(fn.header) or SENDER_CHECK.search(fn.body))
        names = set(re.findall(r"(\w+)\s*(?:,|$)", fn.params))
        for m in re.finditer(r"(\w+)\s*\.delegatecall\b", fn.body):
            if external and not guarded and m.group(1) in names:
                yield "sol-delegatecall", fn.start + m.start()
        # call options contain braces; blank them (same length) before splitting statements
        flat = re.sub(r"(\.(?:call|delegatecall|staticcall))(\{[^{}]*\})",
                      lambda m: m.group(1) + " " * len(m.group(2)), fn.body)
        for m in re.finditer(r"[^;{}]+", flat):
            stmt = m.group(0)
            call = re.match(r"\s*(?!(?:require|assert|if|return)\b)[A-Za-z_][\w.\[\]()]*?\.(?:send|call|staticcall|delegatecall)\s*\(", stmt)
            if call:
                yield "sol-unchecked-call", fn.start + m.start() + len(stmt) - len(stmt.lstrip())
        if external and not guarded:
            if m := re.search(r"\bselfdestruct\s*\(", fn.body):
                yield "sol-selfdestruct", fn.start + m.start()
            if fn.name.startswith("initialize") and not re.search(r"\brequire\s*\(", fn.body):
                yield "sol-open-initializer", fn.start
        if (m := re.search(r"\becrecover\s*\(", fn.body)) and "address(0" not in fn.body:
            yield "sol-ecrecover-zero", fn.start + m.start()
        if (m := re.search(r"\.(?:getReserves|slot0)\s*\(", fn.body)) and "/" in fn.body:
            yield "sol-spot-price", fn.start + m.start()


def analyze(target_dir: Path, target_id: str) -> tuple[list, dict]:
    out: list[dict] = []
    checked = 0
    for p in sorted(target_dir.rglob("*.sol")):
        rel = p.relative_to(target_dir)
        if VENDORED & set(rel.parts) or p.name.endswith((".t.sol", ".s.sol")):
            continue
        checked += 1
        code = blank_noise(p.read_text(encoding="utf-8", errors="replace"))
        for rule, offset in sorted(set(hits(code)), key=lambda h: (h[1], h[0])):
            category, cwe, severity, title, impact, fix = RULES[rule]
            line = code.count("\n", 0, offset) + 1
            posix = rel.as_posix()
            out.append(base_finding(
                title=f"{title} in {posix}:{line}", category=category, cwe=cwe, target_id=target_id,
                file=posix, start=line, end=line, excerpt=read_lines(target_dir, posix, line),
                tool="builtin-solidity", rule_id=rule, description=f"{title}. {impact}",
                severity=severity, impact=impact, remediation=fix))
    return out, {"tool": "builtin-solidity", "available": True, "files": checked}
