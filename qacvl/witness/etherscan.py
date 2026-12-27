"""Etherscan V2: a second, independent way to see the chain.

Etherscan V1 was retired.  V2 keeps the same key and adds a chainid
parameter, and the free plan covers only some chains.  This client says
so plainly instead of failing quietly: a refusal from Etherscan is
raised as an EtherscanError carrying the message the API gave.

Everything here is a read.  The proxy module exposes read-only JSON-RPC
methods, so this client can also sit in a chain-read quorum as a
provider that is independent of any RPC endpoint.

Nothing in this package may import the audit engine.  The witness exists
to disagree with it.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_BASE_URL = "https://api.etherscan.io/v2/api"

# Etherscan V2 is addressed by chain id, not by a separate host per chain.
CHAIN_IDS: Dict[str, int] = {
    "ethereum": 1,
    "mainnet": 1,
    "eth": 1,
    "sepolia": 11155111,
    "bsc": 56,
    "bnb": 56,
    "binance": 56,
    "polygon": 137,
    "matic": 137,
    "arbitrum": 42161,
    "base": 8453,
    "optimism": 10,
    "avalanche": 43114,
}

# The read-only JSON-RPC methods Etherscan's proxy module will serve.
PROXY_METHODS = (
    "eth_blockNumber",
    "eth_getCode",
    "eth_call",
    "eth_getBalance",
    "eth_chainId",
)


class EtherscanError(RuntimeError):
    """The API refused, or answered with something unusable."""


def chain_id_for(chain: str) -> Optional[int]:
    """Map a chain name to the Etherscan V2 chain id."""
    if chain is None:
        return None
    text = str(chain).strip().lower()
    if text.isdigit():
        return int(text)
    return CHAIN_IDS.get(text)


class EtherscanClient:
    """A rate-limited, read-only Etherscan V2 client."""

    def __init__(self, api_key: str, chain: str = "ethereum",
                 base_url: str = DEFAULT_BASE_URL, timeout: float = 30.0,
                 max_calls_per_second: float = 3.0):
        self.api_key = (api_key or "").strip()
        self.chain = (chain or "ethereum").strip().lower()
        self.chain_id = chain_id_for(self.chain)
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = float(timeout)
        self._min_interval = 1.0 / float(max_calls_per_second or 3.0)
        self._last_call = 0.0
        self._lock = threading.Lock()
        self.calls = 0

    # ------------------------------------------------------------- plumbing
    @property
    def configured(self) -> bool:
        return bool(self.api_key) and self.chain_id is not None

    def _throttle(self) -> None:
        """Keep under the plan's call rate, so a scan does not trip it."""
        with self._lock:
            wait = self._min_interval - (time.time() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.time()

    def _get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """One GET against the V2 API.  Returns the parsed body."""
        if not self.api_key:
            raise EtherscanError("no etherscan api key configured")
        if self.chain_id is None:
            raise EtherscanError("unknown chain %r" % self.chain)
        query = {"chainid": str(self.chain_id), "apikey": self.api_key}
        for key, value in params.items():
            if value is None:
                continue
            query[key] = str(value)
        url = "%s?%s" % (self.base_url, urllib.parse.urlencode(query))
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        self._throttle()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise EtherscanError("http %s from etherscan" % exc.code) from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise EtherscanError("etherscan unreachable: %s" % exc) from exc
        try:
            parsed = json.loads(body)
        except ValueError as exc:
            raise EtherscanError("etherscan returned non-json") from exc
        self.calls += 1
        if not isinstance(parsed, dict):
            raise EtherscanError("etherscan returned an unexpected shape")
        status = str(parsed.get("status", "1"))
        if status != "1":
            raise EtherscanError(str(parsed.get("result")
                                     or parsed.get("message")
                                     or "etherscan refused the request"))
        return parsed

    # ---------------------------------------------------------------- reads
    def source_code(self, address: str) -> Dict[str, Any]:
        """The verified source of a contract, normalised.

        A contract that is not verified comes back with an empty source
        and is_verified False, which is a fact and not an error.
        """
        body = self._get({"module": "contract", "action": "getsourcecode",
                          "address": address})
        entries = body.get("result") or []
        if not isinstance(entries, list) or not entries:
            raise EtherscanError("no source returned for %s" % address)
        entry = entries[0] if isinstance(entries[0], dict) else {}
        raw = entry.get("SourceCode") or ""
        contract_name = entry.get("ContractName") or ""
        abi_text = entry.get("ABI") or ""
        return {
            "address": address,
            "contract_name": contract_name,
            "compiler": entry.get("CompilerVersion") or "",
            "optimization": entry.get("OptimizationUsed"),
            "is_verified": bool(raw.strip()) and raw.strip() != "Contract source code not verified",
            "is_proxy": str(entry.get("Proxy", "0")) == "1",
            "implementation": entry.get("Implementation") or "",
            "files": parse_source_files(raw, contract_name),
            "abi": abi_text if abi_text.startswith("[") else "",
        }

    def logs(self, topic0: Optional[str] = None, from_block: Optional[int] = None,
             to_block: Optional[int] = None, address: Optional[str] = None,
             page: int = 1, offset: int = 1000) -> List[Dict[str, Any]]:
        """Event logs, filtered by topic0 and optionally by address."""
        params: Dict[str, Any] = {"module": "logs", "action": "getLogs",
                                  "page": page, "offset": offset}
        if topic0:
            params["topic0"] = topic0
        if from_block is not None:
            params["fromBlock"] = from_block
        if to_block is not None:
            params["toBlock"] = to_block
        if address:
            params["address"] = address
        body = self._get(params)
        result = body.get("result")
        if not isinstance(result, list):
            raise EtherscanError("etherscan returned no logs")
        return [entry for entry in result if isinstance(entry, dict)]

    def contract_creation(self, address: str) -> Dict[str, Any]:
        """Who deployed this contract, and through which factory."""
        body = self._get({"module": "contract", "action": "getcontractcreation",
                          "contractaddresses": address})
        entries = body.get("result") or []
        if not isinstance(entries, list) or not entries:
            raise EtherscanError("no creation record for %s" % address)
        entry = entries[0] if isinstance(entries[0], dict) else {}
        return {
            "address": address,
            "creator": entry.get("contractCreator") or "",
            "factory": entry.get("contractFactory") or "",
            "tx_hash": entry.get("txHash") or "",
            "block_number": int(entry.get("blockNumber") or 0),
        }

    # --------------------------------------------------------- proxy module
    def proxy(self, method: str, params: Optional[Sequence[Any]] = None,
              block: Optional[str] = None) -> Any:
        """A read-only JSON-RPC call through Etherscan's proxy module."""
        if method not in PROXY_METHODS:
            raise EtherscanError("method %r is not served by the proxy" % method)
        params = list(params or [])
        query: Dict[str, Any] = {"module": "proxy", "action": method}
        if method == "eth_getCode":
            query["address"] = params[0]
            query["tag"] = block or "latest"
        elif method == "eth_call":
            call = params[0] if params else {}
            query["to"] = call.get("to", "")
            query["data"] = call.get("data", "0x")
            query["tag"] = block or "latest"
        elif method == "eth_getBalance":
            query["address"] = params[0]
            query["tag"] = block or "latest"
        elif method == "eth_chainId":
            query["tag"] = block or "latest"
        body = self._get(query)
        return body.get("result")

    def block_number(self) -> Optional[int]:
        result = self.proxy("eth_blockNumber")
        try:
            return int(result, 16)
        except (TypeError, ValueError):
            return None

    def eth_call(self, to: str, data: str = "0x",
                 block: Optional[str] = None) -> Optional[str]:
        result = self.proxy("eth_call", [{"to": to, "data": data}], block)
        return result if isinstance(result, str) else None

    def eth_get_code(self, address: str, block: Optional[str] = None) -> Optional[str]:
        result = self.proxy("eth_getCode", [address], block)
        return result if isinstance(result, str) else None


def parse_source_files(raw: str, contract_name: str = "") -> List[Dict[str, str]]:
    """Split a verified source blob into the files it contains.

    Etherscan returns either one Solidity file or a standard-json
    document wrapped in an extra pair of braces.  Both are unwrapped
    here so the caller always receives a list of files.
    """
    text = (raw or "").strip()
    if not text:
        return []
    if text == "Contract source code not verified":
        return []
    if text.startswith("{{"):
        inner = text[1:-1] if text.endswith("}}") else text
        try:
            blob = json.loads(inner)
        except ValueError:
            blob = None
        sources = (blob or {}).get("sources") if isinstance(blob, dict) else None
        if isinstance(sources, dict):
            files: List[Dict[str, str]] = []
            for path, item in sorted(sources.items()):
                content = ""
                if isinstance(item, dict):
                    content = item.get("content") or ""
                if content:
                    files.append({"path": str(path), "content": content})
            if files:
                return files
        return []
    name = (contract_name or "Contract").strip() or "Contract"
    if not name.endswith(".sol"):
        name += ".sol"
    return [{"path": name, "content": text}]


class EtherscanRpcProvider:
    """Adapts the Etherscan proxy module to the witness quorum.

    The quorum counts providers, not transports, so an explorer that
    answers the same read is a genuine second opinion on the chain.
    """

    def __init__(self, client: EtherscanClient):
        self.client = client

    @property
    def name(self) -> str:
        return "etherscan:%s" % self.client.chain

    def rpc_call(self, method: str, params: Optional[Sequence[Any]] = None,
                 block: Optional[str] = None) -> Any:
        params = list(params or [])
        if method == "eth_getCode":
            return self.client.eth_get_code(params[0], block)
        if method == "eth_call":
            call = params[0] if params else {}
            if isinstance(call, str):
                call = {"to": call, "data": "0x"}
            return self.client.eth_call(call.get("to", ""),
                                        call.get("data", "0x"), block)
        if method == "eth_getBalance":
            result = self.client.proxy("eth_getBalance", [params[0]], block)
            return result if isinstance(result, str) else None
        if method == "eth_blockNumber":
            return self.client.block_number()
        raise EtherscanError("method %r is not served by the proxy" % method)
