"""The pipeline must attribute every drop to the right letter."""

from __future__ import annotations

import os

from qacvl.audit import pipeline
from qacvl.witness.rpc import RpcWitness

TARGET = {"slot": "vault-1", "address": "0x" + "11" * 20,
          "chain": "bsc", "repo_path": None}


def test_no_chain_is_a_freshness_problem_not_an_authority_problem():
    rpc = RpcWitness(urls=(), quorum=2)
    result = pipeline.run(dict(TARGET), rpc=rpc)
    letters = [d["letter"] for d in result["drops"]]
    assert "A4" in letters
    assert "A1" not in letters, result["drops"]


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