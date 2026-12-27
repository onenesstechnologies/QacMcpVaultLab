"""The Etherscan client must talk V2 and refuse cleanly.

Etherscan V1 was retired, so every call carries a chainid.  A refusal
from the API has to surface as an error that names the reason, not as
a silent empty result.
"""

from __future__ import annotations

import json

import pytest

from qacvl.witness.etherscan import (EtherscanClient, EtherscanError,
                                     EtherscanRpcProvider, chain_id_for,
                                     parse_source_files)


class _Response:
    def __init__(self, body):
        self._body = body.encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_the_chain_names_map_to_etherscan_chain_ids():
    assert chain_id_for("ethereum") == 1
    assert chain_id_for("bsc") == 56
    assert chain_id_for("polygon") == 137
    assert chain_id_for("base") == 8453
    assert chain_id_for("1") == 1
    assert chain_id_for("nowhere") is None


def test_an_unconfigured_client_says_so():
    client = EtherscanClient("", chain="ethereum")
    assert client.configured is False
    with pytest.raises(EtherscanError):
        client.source_code("0x" + "11" * 20)


def test_every_call_carries_the_chain_id(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout=None):
        seen["url"] = request.full_url
        return _Response(json.dumps({"status": "1", "message": "OK",
                                     "result": []}))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = EtherscanClient("key", chain="polygon")
    client.logs(topic0="0x" + "aa" * 32, from_block=1, to_block=2)
    assert "chainid=137" in seen["url"]
    assert "apikey=key" in seen["url"]
    assert "module=logs" in seen["url"]


def test_a_refusal_is_raised_with_the_reason(monkeypatch):
    def fake_urlopen(request, timeout=None):
        return _Response(json.dumps({
            "status": "0", "message": "NOTOK",
            "result": "Free API access is not supported for this chain."}))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = EtherscanClient("key", chain="bsc")
    with pytest.raises(EtherscanError) as excinfo:
        client.source_code("0x" + "11" * 20)
    assert "not supported for this chain" in str(excinfo.value)


def test_source_code_is_normalised(monkeypatch):
    payload = {"status": "1", "message": "OK", "result": [{
        "SourceCode": "contract A { function deposit(uint256 a, address b) {} }",
        "ContractName": "A", "CompilerVersion": "v0.8.20",
        "ABI": "[]", "Proxy": "0", "Implementation": ""}]}

    def fake_urlopen(request, timeout=None):
        return _Response(json.dumps(payload))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = EtherscanClient("key", chain="ethereum")
    source = client.source_code("0x" + "11" * 20)
    assert source["is_verified"] is True
    assert source["contract_name"] == "A"
    assert source["files"][0]["path"] == "A.sol"


def test_an_unverified_contract_is_a_fact_not_an_error(monkeypatch):
    payload = {"status": "1", "message": "OK", "result": [{
        "SourceCode": "Contract source code not verified",
        "ContractName": "", "CompilerVersion": "", "ABI": "[]",
        "Proxy": "0", "Implementation": ""}]}

    def fake_urlopen(request, timeout=None):
        return _Response(json.dumps(payload))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = EtherscanClient("key", chain="ethereum")
    source = client.source_code("0x" + "11" * 20)
    assert source["is_verified"] is False
    assert source["files"] == []


def test_a_multi_file_source_is_split_into_its_files():
    blob = json.dumps({"language": "Solidity",
                       "sources": {"a/A.sol": {"content": "contract A {}"},
                                   "b/B.sol": {"content": "contract B {}"}}})
    files = parse_source_files("{%s}" % blob, "A")
    assert [f["path"] for f in files] == ["a/A.sol", "b/B.sol"]


def test_a_single_file_source_is_one_file():
    files = parse_source_files("contract A {}", "A")
    assert files == [{"path": "A.sol", "content": "contract A {}"}]


def test_the_rpc_provider_refuses_to_write():
    client = EtherscanClient("key", chain="ethereum")
    provider = EtherscanRpcProvider(client)
    assert provider.name == "etherscan:ethereum"
    with pytest.raises(EtherscanError):
        provider.rpc_call("eth_sendRawTransaction", [])
