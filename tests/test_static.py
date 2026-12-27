"""The static checks must find the obvious things and stay quiet otherwise."""

from __future__ import annotations

from qacvl.audit import static

SOLIDITY = """
contract Vault {
    function deposit(uint256 amount) external payable {
        payable(msg.sender).transfer(amount);
    }
    function take(address target) external {
        target.call{value: address(this).balance}("");
    }
    function auth() external view returns (uint256) {
        return tx.origin;
    }
}
"""

RUST = """
pub fn withdraw(amount: u64, shares: u64) -> u64 {
    let total = shares + amount;
    total.unwrap()
}
"""


def _titles(findings):
    return {f["title"] for f in findings}


def test_solidity_findings_are_found():
    findings = static.scan_text(SOLIDITY, "solidity", "Vault.sol")
    titles = _titles(findings)
    assert "Unchecked external call return value" in titles
    assert "tx.origin used for authorisation" in titles
    assert "Low-level call forwards all remaining gas" in titles


def test_rust_findings_are_found():
    findings = static.scan_text(RUST, "rust", "vault.rs")
    titles = _titles(findings)
    assert "Unwrapping a Result or Option" in titles


def test_comments_do_not_raise_findings():
    quiet = "// tx.origin\n// selfdestruct(\n/* delegatecall( */\n"
    assert static.scan_text(quiet, "solidity", "quiet.sol") == []


def test_every_finding_carries_a_signal_and_a_channel():
    for finding in static.scan_text(SOLIDITY, "solidity", "Vault.sol"):
        assert finding["signals"]
        assert finding["channel"] == "static"
        assert finding["evidence"]["line"] >= 1


def test_an_unknown_extension_is_ignored(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("tx.origin", encoding="utf-8")
    assert static.scan_file(str(path)) == []