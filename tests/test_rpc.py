"""The quorum must be real.

A chain observation counts only when independent providers agree at the
same block.  These tests use a fake provider, so they check the rule
itself and never touch a network.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from qacvl.witness.rpc import RpcWitness


class FakeProvider:
    """A provider that answers from a fixed table."""

    def __init__(self, name: str, head: int = 1000,
                 code: str = "0x6060", calls: Optional[Dict[str, Any]] = None):
        self.name = name
        self.head = head
        self.code = code
        self.calls = calls or {}
        self.seen: List[Any] = []

    def rpc_call(self, method: str, params: Optional[Sequence[Any]] = None,
                 block: Optional[str] = None) -> Any:
        self.seen.append((method, list(params or []), block))
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_getCode":
            return self.code
        return self.calls.get(method, "0x")


def test_a_lone_provider_cannot_reach_quorum():
    witness = RpcWitness([], quorum=2, providers=[FakeProvider("a")])
    assert witness.configured is False


def test_two_agreeing_providers_reach_quorum():
    witness = RpcWitness([], quorum=2,
                         providers=[FakeProvider("a"), FakeProvider("b")])
    result = witness.call("eth_getCode", ["0x" + "11" * 20])
    assert result["ok"] is True
    assert result["quorum"] == 2
    assert result["identical"] is True
    assert sorted(result["providers"]) == ["a", "b"]


def test_two_disagreeing_providers_do_not():
    witness = RpcWitness([], quorum=2, providers=[
        FakeProvider("a", code="0xaa"), FakeProvider("b", code="0xbb")])
    result = witness.call("eth_getCode", ["0x" + "11" * 20])
    assert result["ok"] is False
    assert result["identical"] is False
    assert result["disagreements"]


def test_three_providers_two_agreeing_still_reach_quorum():
    witness = RpcWitness([], quorum=2, providers=[
        FakeProvider("a", code="0xaa"), FakeProvider("b", code="0xaa"),
        FakeProvider("c", code="0xbb")])
    result = witness.call("eth_getCode", ["0x" + "11" * 20])
    assert result["ok"] is True
    assert result["quorum"] == 2
    assert result["disagreements"] == ["c"]


def test_a_read_is_pinned_to_one_block_for_every_provider():
    provider = FakeProvider("a")
    witness = RpcWitness([], quorum=1, providers=[provider])
    witness.call("eth_getCode", ["0x" + "11" * 20])
    assert provider.seen[-1][2] == hex(1000)


def test_the_lowest_head_is_used_so_every_provider_can_answer():
    witness = RpcWitness([], quorum=1, providers=[
        FakeProvider("a", head=1005), FakeProvider("b", head=1000)])
    witness.head_ttl = 0.0
    assert witness.block_number() == 1000


def test_a_pinned_block_overrides_the_head():
    witness = RpcWitness([], quorum=1, providers=[FakeProvider("a")],
                         pinned_block=42)
    result = witness.call("eth_getCode", ["0x" + "11" * 20])
    assert result["block"] == "0x2a"


def test_an_eth_call_carries_its_block_in_the_second_position():
    provider = FakeProvider("a")
    witness = RpcWitness([], quorum=1, providers=[provider])
    witness.call("eth_call", [{"to": "0x" + "11" * 20, "data": "0x18160ddd"}])
    method, params, block = provider.seen[-1]
    assert method == "eth_call"
    assert params == [{"to": "0x" + "11" * 20, "data": "0x18160ddd"}]
    assert block == hex(1000)


def test_total_supply_sends_a_proper_call_object():
    provider = FakeProvider("a", calls={"eth_call": "0x2a"})
    witness = RpcWitness([], quorum=1, providers=[provider])
    result = witness.total_supply("0x" + "11" * 20)
    assert result["ok"] is True
    method, params, _ = provider.seen[-1]
    assert method == "eth_call"
    assert params[0]["to"] == "0x" + "11" * 20
    assert params[0]["data"] == "0x18160ddd"


def test_total_assets_sends_a_proper_call_object():
    provider = FakeProvider("a", calls={"eth_call": "0x2a"})
    witness = RpcWitness([], quorum=1, providers=[provider])
    witness.total_assets("0x" + "11" * 20)
    method, params, _ = provider.seen[-1]
    assert method == "eth_call"
    assert params[0]["data"] == "0x01e1d114"


def test_a_write_is_refused():
    witness = RpcWitness([], quorum=1, providers=[FakeProvider("a")])
    result = witness.call("eth_sendRawTransaction", ["0xdeadbeef"])
    assert result["ok"] is False
    assert "read-only" in result["error"]


def test_a_provider_that_raises_is_counted_as_no_answer():
    class Broken(FakeProvider):
        def rpc_call(self, method, params=None, block=None):
            raise RuntimeError("boom")

    witness = RpcWitness([], quorum=2,
                         providers=[FakeProvider("a"), Broken("b")])
    result = witness.call("eth_getCode", ["0x" + "11" * 20])
    assert result["ok"] is False
    assert "boom" in result["error"]
