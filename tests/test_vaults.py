"""Finding vaults must be measured, not asserted.

The topics and the selector tables are pinned here against the
witness's own Keccak, so a typo in either one fails the build instead
of quietly emptying the funnel.
"""

from __future__ import annotations

from qacvl.audit import vaults
from qacvl.witness.keccak import keccak256_hex

VAULT_SOURCE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MyVault {
    address public asset;
    uint256 public totalSupply;

    function deposit(uint256 assets, address owner) external returns (uint256) {}
    function mint(uint256 shares, address owner) external returns (uint256) {}
    function withdraw(uint256 assets, address receiver, address owner) external {}
    function redeem(uint256 shares, address receiver, address owner) external {}
    function totalAssets() public view returns (uint256) {}
    function convertToShares(uint256 assets) public view returns (uint256) {}
    function convertToAssets(uint256 shares) public view returns (uint256) {}
    function balanceOf(address owner) public view returns (uint256) {}
    function maxDeposit(address owner) public view returns (uint256) {}
    function maxWithdraw(address owner) public view returns (uint256) {}
}
"""

TOKEN_SOURCE = """
pragma solidity ^0.8.20;
contract MyToken {
    function transfer(address to, uint256 amount) external returns (bool) {}
    function approve(address spender, uint256 amount) external returns (bool) {}
    function balanceOf(address owner) public view returns (uint256) {}
    function totalSupply() public view returns (uint256) {}
}
"""


def _log(address, topic, block):
    return {"address": address, "topics": [topic], "blockNumber": hex(block)}


def test_the_event_topics_are_the_real_keccak_of_the_signatures():
    assert vaults.DEPOSIT_TOPIC == keccak256_hex(
        b"Deposit(address,address,uint256,uint256)")
    assert vaults.WITHDRAW_TOPIC == keccak256_hex(
        b"Withdraw(address,address,address,uint256,uint256)")
    assert vaults.DEPOSIT_TOPIC_SIMPLE == keccak256_hex(
        b"Deposit(address,uint256)")
    assert vaults.WITHDRAW_TOPIC_SIMPLE == keccak256_hex(
        b"Withdraw(address,uint256)")


def test_a_vault_source_is_recognised():
    result = vaults.classify_source(VAULT_SOURCE)
    assert result["is_vault"] is True
    assert result["core_missing"] == []
    assert result["contract_name"] == "MyVault"
    assert "deposit" in result["functions"]


def test_a_token_source_is_not_a_vault():
    result = vaults.classify_source(TOKEN_SOURCE)
    assert result["is_vault"] is False
    assert result["core_missing"]


def test_comments_do_not_pretend_to_be_functions():
    source = "// function deposit(uint256 a, address b) external {}\ncontract X {}"
    assert "deposit" not in vaults.functions_in_source(source)


def test_logs_become_candidates_ranked_by_use():
    entries = [
        _log("0xAAA", vaults.DEPOSIT_TOPIC, 100),
        _log("0xAAA", vaults.DEPOSIT_TOPIC, 101),
        _log("0xAAA", vaults.WITHDRAW_TOPIC, 102),
        _log("0xBBB", vaults.DEPOSIT_TOPIC, 103),
        _log("0xCCC", "0x" + "ff" * 32, 104),
    ]
    result = vaults.classify_logs(entries)
    assert result["contracts"] == 2
    assert result["candidates"][0]["address"] == "0xaaa"
    assert result["candidates"][0]["deposits"] == 2
    assert result["candidates"][0]["withdrawals"] == 1
    assert result["candidates"][0]["first_block"] == 100
    assert result["candidates"][0]["last_block"] == 102


def test_a_candidate_with_no_events_scores_nothing():
    score = vaults.score_candidate({"deposits": 0, "withdrawals": 0})
    assert score["signals"] == []
    assert score["channels"] == []


def test_events_and_source_together_make_two_channels():
    candidate = {"deposits": 5, "withdrawals": 2}
    classification = vaults.classify_source(VAULT_SOURCE)
    score = vaults.score_candidate(candidate, classification)
    assert "onchain" in score["channels"]
    assert "code" in score["channels"]
    assert "S1_DISPATCH" in score["signals"]
    assert "S4_VAULTS_VALUE" in score["signals"]


def test_events_alone_are_only_one_channel():
    score = vaults.score_candidate({"deposits": 5, "withdrawals": 0})
    assert score["channels"] == ["onchain"]
    assert "S4_VAULTS_VALUE" not in score["signals"]


def test_addresses_in_source_are_found():
    source = "address constant X = 0x1b4d88f5f38988bea334c79f48aa69beeefe2e1e;"
    assert vaults.addresses_in_source(source) == \
        ["0x1b4d88f5f38988bea334c79f48aa69beeefe2e1e"]
