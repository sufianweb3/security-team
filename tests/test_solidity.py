"""Builtin Solidity checks: each seeded weakness is reported, safe code and comments are not,
and every finding survives the ledger's evidence verification."""
import pytest

from auditor.adapters import solidity
from auditor.findings import Ledger
from auditor.pipeline import run_all
from auditor.policy import PROJECT_ROOT

BAD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bad {
    address owner;
    function onlyMe() external { require(tx.origin == owner, "no"); }
    function exec(address impl, bytes calldata d) external { impl.delegatecall(d); }
    function pay(address payable to) external { to.send(1 ether); }
    function kill() external { selfdestruct(payable(msg.sender)); }
    function roll() external view returns (uint) { return uint(keccak256(abi.encode(block.timestamp, block.prevrandao))) % 6; }
    function initialize(address o) public { owner = o; }
    function who(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
    function price(address pair) external view returns (uint) {
        (uint112 a, uint112 b,) = IPair(pair).getReserves();
        return b / a;
    }
}
"""

SAFE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// tx.origin == owner is wrong; selfdestruct(x) too
/* impl.delegatecall(d);  to.send(1); */
contract Safe {
    address owner;
    event Note(string s);
    function note() external { emit Note("tx.origin == owner and selfdestruct("); }
    function pay(address payable to) external {
        (bool ok, ) = to.call{value: 1}("");
        require(ok);
        require(to.send(1), "x");
    }
    function initialize(address o) public initializer { owner = o; }
    function deadline(uint d) external view { require(block.timestamp <= d); }
    function kill() external onlyOwner { selfdestruct(payable(owner)); }
    function who(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view {
        address signer = ecrecover(h, v, r, s);
        require(signer != address(0) && signer == owner);
    }
}
"""

EXPECTED = {"sol-tx-origin", "sol-delegatecall", "sol-unchecked-call", "sol-selfdestruct",
            "sol-weak-randomness", "sol-open-initializer", "sol-ecrecover-zero", "sol-spot-price"}


def scan(tmp_path, source):
    tdir = tmp_path / "t"
    tdir.mkdir()
    (tdir / "C.sol").write_text(source)
    findings, cov = solidity.analyze(tdir, "t")
    assert cov["available"] is True
    return findings


def test_seeded_weaknesses_found(tmp_path):
    found = scan(tmp_path, BAD)
    assert {f["source"]["rule_id"] for f in found} == EXPECTED
    assert all(f["verification"]["status"] == "potential" for f in found)


def test_safe_code_comments_and_strings_are_quiet(tmp_path):
    assert [f["source"]["rule_id"] for f in scan(tmp_path, SAFE)] == []


def test_findings_pass_the_ledger(tmp_path):
    found = scan(tmp_path, BAD)
    ledger = Ledger(tmp_path / "findings.json")
    for f in found:
        ok, msg = ledger.add(f, tmp_path, actor="builtin-solidity")
        assert ok, msg
    assert len(ledger.findings) >= len(EXPECTED) - 1
    for f in ledger.findings:
        assert any(e["verified"] for e in f["evidence"]), f["title"]


def test_vendored_dependencies_skipped(tmp_path):
    lib = tmp_path / "t" / "node_modules" / "x"
    lib.mkdir(parents=True)
    (lib / "C.sol").write_text(BAD)
    assert solidity.analyze(tmp_path / "t", "t")[0] == []


@pytest.mark.parametrize("scope", ["vulnapp-local"])
def test_pipeline_runs_solidity_checks(scope):
    out = run_all(str(PROJECT_ROOT / "config" / "scopes" / f"{scope}.yaml"))
    state = (PROJECT_ROOT / out["run_dir"] / "state.json").read_text(encoding="utf-8")
    assert "builtin-solidity" in state
