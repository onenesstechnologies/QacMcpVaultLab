"""The pipeline must attribute every drop to the right letter."""

from __future__ import annotations

import os

from qacvl.audit import pipeline
from qacvl.witness.rpc import RpcWitness

TARGET = {"slot": "vault-1", "address": "0x" + "11" * 20,
          "chain": "bsc", "repo_path": None}

VAULT_BYTECODE = "0x6080604052" + "".join(
    "63" + selector for selector in (
        "6e553f65",   # deposit(uint256,address)
        "b460af94",   # withdraw(uint256,address,address)
        "01e1d114",   # totalAssets()
        "38d52e0f",   # asset()
        "18160ddd",   # totalSupply()
        "e66f53b7",   # curator()
    ))


class FakeRpc:
    """A quorum that answers, so the funnel can be walked to the end."""

    def __init__(self, code=VAULT_BYTECODE, total_assets=10 ** 18):
        self.code_bytes = code
        self._total_assets = total_assets
        self.configured = True
        self.reads = []

    def code(self, address):
        self.reads.append("eth_getCode")
        return {"ok": True, "result": self.code_bytes, "quorum": 2,
                "providers": ["a", "b"], "identical": True}

    def total_supply(self, address):
        self.reads.append("totalSupply")
        return {"ok": True, "result": hex(1234), "quorum": 2,
                "providers": ["a", "b"], "identical": True}

    def total_assets(self, address):
        self.reads.append("totalAssets")
        return {"ok": True, "result": hex(self._total_assets), "quorum": 2,
                "providers": ["a", "b"], "identical": True}


def test_no_chain_is_a_freshness_problem_not_an_authority_problem():
    rpc = RpcWitness(urls=(), quorum=2)
    result = pipeline.run(dict(TARGET), rpc=rpc)
    letters = [d["letter"] for d in result["drops"]]
    assert "A4" in letters
    assert "A1" not in letters, result["drops"]


def test_a_wall_at_gate0_does_not_crash_the_pipeline():
    """A wall must not reach code that assumes the funnel passed."""
    rpc = FakeRpc(code="0x60")
    result = pipeline.run(dict(TARGET), rpc=rpc)
    letters = [d["letter"] for d in result["drops"]]
    assert "A1" in letters


def test_the_funnel_reaches_the_end_when_the_vault_is_real():
    rpc = FakeRpc()
    result = pipeline.run(dict(TARGET), rpc=rpc)
    titles = [f["title"] for f in result["findings"]]
    assert "Vault V2 dispatch present with a readable value sink" in titles
    assert "Deployed dispatch table enumerated" in titles


def test_the_census_is_recorded_once():
    rpc = FakeRpc()
    result = pipeline.run(dict(TARGET), rpc=rpc)
    titles = [f["title"] for f in result["findings"]]
    assert titles.count("Deployed dispatch table enumerated") == 1
    assert titles.count("Vault V2 dispatch present with a readable value sink") == 1


def test_the_price_gate_is_turned_on_by_a_real_total_assets_read():
    rpc = FakeRpc()
    result = pipeline.run(dict(TARGET), rpc=rpc)
    assert "totalAssets" in rpc.reads
    observed = result["observed"]
    assert observed["total_assets"] == 10 ** 18
    assert observed["supply"] == 1234


def test_a_vault_with_no_value_is_dropped_with_the_price_letter():
    rpc = FakeRpc(total_assets=0)
    result = pipeline.run(dict(TARGET), rpc=rpc)
    letters = [d["letter"] for d in result["drops"]]
    assert "A2" in letters, result["drops"]


def test_a_number_is_attached_when_the_vault_reports_its_holdings():
    """A drain moves a known amount once the vault has priced itself."""
    rpc = FakeRpc()
    result = pipeline.run(dict(TARGET), rpc=rpc)
    finding = [f for f in result["findings"]
               if f["category"] == "vault-structure"][0]
    assert "S8_FUNDS_AT_RISK" in finding["signals"]
    assert finding["evidence"]["total_assets"] == 10 ** 18


def test_no_number_is_attached_when_the_vault_holds_nothing():
    """A vault that holds nothing has no number to attach.

    The A2 price drop removes the vault-structure finding entirely, so
    the check is that no finding anywhere carries the funds-at-risk
    signal, and that the drop is logged with the right letter.
    """
    rpc = FakeRpc(total_assets=0)
    result = pipeline.run(dict(TARGET), rpc=rpc)
    for finding in result["findings"]:
        assert "S8_FUNDS_AT_RISK" not in finding["signals"], finding
    letters = [d["letter"] for d in result["drops"]]
    assert "A2" in letters, result["drops"]


def test_a_missing_source_tree_is_logged_as_price():
    rpc = RpcWitness(urls=(), quorum=2)
    result = pipeline.run(dict(TARGET), rpc=rpc)
    stages = {d["stage"] for d in result["drops"]}
    assert "source" in stages


def test_the_source_is_still_read_when_the_chain_is_unreachable(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Vault.sol").write_text(
        "contract V { function f() public { tx.origin; } }", encoding="utf-8")
    target = dict(TARGET)
    target["repo_path"] = str(repo)
    rpc = RpcWitness(urls=(), quorum=2)
    result = pipeline.run(target, rpc=rpc)
    titles = [f["title"] for f in result["findings"]]
    assert "tx.origin used for authorisation" in titles
    assert result["findings"], "the funnel short-circuited the source read"


def test_a_wall_in_the_funnel_does_not_stop_the_source_read(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Vault.rs").write_text(
        "pub fn f() { let x = y.unwrap(); }", encoding="utf-8")
    target = dict(TARGET)
    target["repo_path"] = str(repo)
    result = pipeline.run(target, rpc=RpcWitness(urls=(), quorum=2))
    titles = [f["title"] for f in result["findings"]]
    assert "Unwrapping a Result or Option" in titles