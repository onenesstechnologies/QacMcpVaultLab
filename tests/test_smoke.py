"""Smoke test: two agents, one vault, no duplicate findings.

This is the check that matters before the fleet is scaled up.  It runs
the real service, the real pipeline and the real ledger.
"""

from __future__ import annotations

import os
import tempfile

from qacvl.config import Config
from qacvl.lab import VaultLab
from qacvl.ledger import Ledger

ADDRESS = "0x" + "7f" * 20

VAULT_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public curator;
    uint256 public totalAssets;

    function deposit(uint256 amount) external payable {
        require(msg.sender != address(0), "zero");
        totalAssets += amount;
    }

    function withdraw(uint256 amount, address to, address who) external {
        to.call{value: amount}("");
    }

    function sweep(address payable to) external {
        to.call{value: address(this).balance}("");
    }
}
"""


def test_two_agents_one_vault_no_duplicates(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Vault.sol").write_text(VAULT_SOL, encoding="utf-8")

    cfg = Config(data_dir=str(tmp_path / "data"), execution_mode="local",
                 max_agents=8)
    os.makedirs(cfg.data_dir, exist_ok=True)
    ledger = Ledger(cfg.db_path)
    lab = VaultLab(cfg, ledger)
    try:
        lab.register_target("vault-1", ADDRESS, repo_path=str(repo))
        spawned = lab.spawn_agent(count=2)
        assert len(spawned["spawned"]) == 2

        lab.assign_target("vault-1")

        # Let the workers drain the assignment.
        import time
        deadline = time.time() + 25
        while time.time() < deadline:
            if lab.ledger.list_findings(slot="vault-1"):
                break
            time.sleep(0.25)

        findings = lab.ledger.list_findings(slot="vault-1")
        assert findings, "the agents produced nothing"

        # Every finding carries exactly one title, and no two share a title.
        titles = [f["title"] for f in findings]
        assert len(titles) == len(set(titles)), titles

        # The static channel must have fired on the value-bearing call.
        assert any("Low-level call forwards all remaining gas" in t for t in titles)

        # The drop log must name a letter.
        drops = lab.ledger.list_gates(slot="vault-1")
        assert drops
        assert all(d["letter"] in (None, "A1", "A2", "A3", "A4") for d in drops)

        status = lab.campaign_status()
        assert status["targets"]["total"] == 1
        assert status["targets"]["covered"] == 1
    finally:
        lab.close()


def test_the_report_is_bounty_shaped(tmp_path):
    cfg = Config(data_dir=str(tmp_path / "data"), execution_mode="external")
    os.makedirs(cfg.data_dir, exist_ok=True)
    ledger = Ledger(cfg.db_path)
    lab = VaultLab(cfg, ledger)
    try:
        lab.register_target("vault-1", ADDRESS, label="Demo vault")
        lab.submit_audit("ag-01", "vault-1", findings=[{
            "title": "Permissionless sweep", "category": "drain",
            "severity": "P2", "signals": ["S2_VALUE_SINK", "S5_PERMISSIONLESS_ENTRY",
                                          "S6_STATIC_DEFECT", "S1_DISPATCH",
                                          "S4_VAULTS_VALUE", "S3_CONTROLLER"],
            "channel": "static", "evidence": {"file": "Vault.sol", "line": 22}}])
        lab.submit_audit("ag-02", "vault-1", findings=[{
            "title": "Permissionless sweep", "category": "drain",
            "severity": "P2", "signals": ["S2_VALUE_SINK", "S5_PERMISSIONLESS_ENTRY",
                                          "S6_STATIC_DEFECT", "S1_DISPATCH",
                                          "S4_VAULTS_VALUE", "S3_CONTROLLER"],
            "channel": "witness", "evidence": {"digest": "0xabc"}}])
        report = lab.export_report("vault-1")
        assert report["ok"] is True
        body = open(report["path"], encoding="utf-8").read()
        assert "DOUBLE-CONFIRMED" in body
        assert "Permissionless sweep" in body
        assert "Vault.sol" in body
    finally:
        lab.close()