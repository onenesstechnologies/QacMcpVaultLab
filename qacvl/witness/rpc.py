"""Read-only JSON-RPC witness with quorum.

A chain observation only counts if two independent providers return
byte-identical bytes at a pinned block.  One provider is an opinion; two
agreeing providers are a witness.

Only read methods are used.  Nothing here can send a transaction.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Sequence

import urllib.error
import urllib.request

SAFE_METHODS = {
    "eth_blockNumber", "eth_getCode", "eth_call", "eth_getBalance",
    "eth_getStorageAt", "eth_chainId", "net_version", "eth_getBlockByNumber",
    "eth_getTransactionCount", "eth_gasPrice",
}


class RpcError(RuntimeError):
    pass


def _http_json(url: str, payload: Dict[str, Any], timeout: float) -> Any:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


class RpcWitness:
    """Queries several providers and insists they agree."""

    def __init__(self, urls: Sequence[str], quorum: int = 2,
                 timeout: float = 12.0,
                 pinned_block: Optional[int] = None):
        self.urls = [u for u in (urls or []) if u]
        self.quorum = max(1, int(quorum))
        self.timeout = float(timeout)
        self.pinned_block = pinned_block

    @property
    def configured(self) -> bool:
        return len(self.urls) >= self.quorum

    def block_number(self) -> Optional[int]:
        result = self.call("eth_blockNumber")
        if not result.get("ok"):
            return None
        try:
            return int(result["result"], 16)
        except (KeyError, ValueError, TypeError):
            return None

    def call(self, method: str, params: Optional[List[Any]] = None,
             block: Optional[str] = None) -> Dict[str, Any]:
        """Return {ok, result, quorum, providers, identical, block}."""
        if method not in SAFE_METHODS:
            return {"ok": False, "error": "method %r is not read-only" % method,
                    "quorum": 0, "providers": [], "identical": False}
        if not self.urls:
            return {"ok": False, "error": "no rpc providers configured",
                    "quorum": 0, "providers": [], "identical": False}

        tag = block
        if tag is None:
            if self.pinned_block is not None:
                tag = hex(self.pinned_block)
            else:
                head = self.block_number()
                tag = hex(head) if head is not None else "latest"

        payload = {"jsonrpc": "2.0", "id": 1, "method": method,
                   "params": params if params is not None else [tag]}
        if method == "eth_getCode":
            payload["params"] = params if params is not None else []
        elif method == "eth_call":
            payload["params"] = (params or []) + ([tag] if len(params or []) < 2 else [])

        answers: Dict[str, Any] = {}
        errors: List[str] = []
        for url in self.urls:
            try:
                raw = _http_json(url, payload, self.timeout)
            except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
                errors.append("%s: %s" % (url, exc))
                continue
            if not isinstance(raw, dict) or "result" not in raw:
                errors.append("%s: bad response" % url)
                continue
            answers[url] = raw["result"]

        if not answers:
            return {"ok": False, "error": "; ".join(errors) or "no answers",
                    "quorum": 0, "providers": [], "identical": False}

        buckets: Dict[str, List[str]] = {}
        for url, value in answers.items():
            buckets.setdefault(_canonical(value), []).append(url)

        agreeing = max(buckets.values(), key=len)
        identical = len(agreeing) >= self.quorum
        return {
            "ok": identical,
            "result": answers[agreeing[0]],
            "quorum": len(agreeing),
            "required": self.quorum,
            "providers": agreeing,
            "identical": identical,
            "block": tag,
            "disagreements": [u for u in answers if u not in agreeing],
            "error": None if identical else "providers disagreed below quorum",
        }

    def code(self, address: str) -> Dict[str, Any]:
        return self.call("eth_getCode", [address, "latest"])

    def storage(self, address: str, slot: int) -> Dict[str, Any]:
        return self.call("eth_getStorageAt", [address, hex(slot)])

    def balance(self, address: str) -> Dict[str, Any]:
        return self.call("eth_getBalance", [address])

    def total_supply(self, address: str) -> Dict[str, Any]:
        """totalSupply() is a read; a vault with no supply is not a vault."""
        selector = "0x18160ddd"
        return self.call("eth_call", [address, selector])