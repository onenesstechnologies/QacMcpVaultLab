"""Read-only JSON-RPC witness with quorum.

A chain observation only counts if two independent providers return
byte-identical bytes at a pinned block.  One provider is an opinion; two
agreeing providers are a witness.

Only read methods are used.  Nothing here can send a transaction.

A provider is either an RPC endpoint or an object exposing
``rpc_call(method, params, block)``.  The second form is how an explorer
joins the quorum: the quorum counts providers, not transports.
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

# Where the block parameter sits in each method's argument list.
BLOCK_POSITION = {
    "eth_getCode": 1,
    "eth_call": 1,
    "eth_getBalance": 1,
    "eth_getStorageAt": 2,
    "eth_getTransactionCount": 1,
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


def _call(address: str, data: str) -> Dict[str, str]:
    """The call object an eth_call carries, in the shape JSON-RPC wants."""
    return {"to": address, "data": data}


class RpcWitness:
    """Queries several providers and insists they agree."""

    def __init__(self, urls: Sequence[str], quorum: int = 2,
                 timeout: float = 12.0,
                 pinned_block: Optional[int] = None,
                 providers: Optional[Sequence[Any]] = None):
        self.urls = [u for u in (urls or []) if u]
        self.providers = list(providers or [])
        self.quorum = max(1, int(quorum))
        self.timeout = float(timeout)
        self.pinned_block = pinned_block
        self._head_cache: Optional[int] = None
        self._head_cached_at = 0.0
        self.head_ttl = 5.0

    @property
    def configured(self) -> bool:
        return len(self.urls) + len(self.providers) >= self.quorum

    # ------------------------------------------------------------- helpers
    def _with_block(self, method: str, params: List[Any], tag: str) -> List[Any]:
        """Put the block in the position the method expects."""
        out = list(params)
        position = BLOCK_POSITION.get(method)
        if position is None:
            return out
        while len(out) <= position:
            out.append(tag)
        out[position] = tag
        return out

    def _min_head(self) -> Optional[int]:
        """The lowest head any provider reports.

        Reading at the lowest head every provider has reached is what
        makes the byte comparison meaningful: providers a second apart
        would otherwise answer at different blocks.
        """
        heads: List[int] = []
        if (self._head_cache is not None
                and time.time() - self._head_cached_at < self.head_ttl):
            return self._head_cache
        for url in self.urls:
            try:
                raw = _http_json(url, {"jsonrpc": "2.0", "id": 1,
                                       "method": "eth_blockNumber",
                                       "params": []}, self.timeout)
                heads.append(int(raw["result"], 16))
            except Exception:
                continue
        for provider in self.providers:
            try:
                value = provider.rpc_call("eth_blockNumber", [], None)
                if value is not None:
                    heads.append(int(value, 16))
            except Exception:
                continue
        if not heads:
            return None
        self._head_cache = min(heads)
        self._head_cached_at = time.time()
        return self._head_cache

    def _tag(self, block: Optional[str]) -> str:
        if block is not None:
            return block
        if self.pinned_block is not None:
            return hex(self.pinned_block)
        head = self._min_head()
        return hex(head) if head is not None else "latest"

    def block_number(self) -> Optional[int]:
        """The head the chain is at, as the providers report it."""
        return self._min_head()

    def call(self, method: str, params: Optional[List[Any]] = None,
             block: Optional[str] = None) -> Dict[str, Any]:
        """Return {ok, result, quorum, providers, identical, block}."""
        if method not in SAFE_METHODS:
            return {"ok": False, "error": "method %r is not read-only" % method,
                    "quorum": 0, "providers": [], "identical": False}
        if not self.urls and not self.providers:
            return {"ok": False, "error": "no rpc providers configured",
                    "quorum": 0, "providers": [], "identical": False}

        base = list(params or [])
        tag = self._tag(block)
        payload_params = self._with_block(method, base, tag)

        answers: Dict[str, Any] = {}
        errors: List[str] = []
        for url in self.urls:
            payload = {"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": payload_params}
            try:
                raw = _http_json(url, payload, self.timeout)
            except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
                errors.append("%s: %s" % (url, exc))
                continue
            if not isinstance(raw, dict) or "result" not in raw:
                errors.append("%s: bad response" % url)
                continue
            answers[url] = raw["result"]

        for provider in self.providers:
            name = getattr(provider, "name", provider.__class__.__name__)
            try:
                value = provider.rpc_call(method, base, tag)
            except Exception as exc:
                errors.append("%s: %s" % (name, exc))
                continue
            if value is None:
                errors.append("%s: no answer" % name)
                continue
            answers[name] = value

        if not answers:
            return {"ok": False, "error": "; ".join(errors) or "no answers",
                    "quorum": 0, "providers": [], "identical": False}

        buckets: Dict[str, List[str]] = {}
        for url, value in answers.items():
            buckets.setdefault(_canonical(value), []).append(url)

        agreeing = max(buckets.values(), key=len)
        identical = len(agreeing) >= self.quorum
        if identical:
            error = None
        elif errors:
            # A provider that failed is a fact about the quorum, and it
            # is more useful than "they disagreed".
            error = "; ".join(errors)
        else:
            error = "providers disagreed below quorum"
        return {
            "ok": identical,
            "result": answers[agreeing[0]],
            "quorum": len(agreeing),
            "required": self.quorum,
            "providers": agreeing,
            "identical": identical,
            "block": tag,
            "disagreements": [u for u in answers if u not in agreeing],
            "error": error,
        }

    def code(self, address: str) -> Dict[str, Any]:
        return self.call("eth_getCode", [address])

    def storage(self, address: str, slot: int) -> Dict[str, Any]:
        return self.call("eth_getStorageAt", [address, hex(slot)])

    def balance(self, address: str) -> Dict[str, Any]:
        return self.call("eth_getBalance", [address])

    def total_supply(self, address: str) -> Dict[str, Any]:
        """totalSupply() is a read; a vault with no supply is not a vault."""
        return self.call("eth_call", [_call(address, "0x18160ddd")])

    def total_assets(self, address: str) -> Dict[str, Any]:
        """totalAssets() is a read; a vault that cannot price itself is not one."""
        return self.call("eth_call", [_call(address, "0x01e1d114")])