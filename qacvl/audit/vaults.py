"""Finding vaults on a chain.

The audit engine does not take a list of vaults from anybody.  It finds
them: an ERC-4626 vault is a contract that emits Deposit and Withdraw
events, so the log stream is the census.  Everything a candidate is
scored on is measured here, from the chain or from verified source.

The event topics below are the Keccak-256 hashes of the event
signatures, computed by the witness implementation and pinned by
tests/test_vaults.py, so a typo narrows the funnel rather than
quietly emptying it.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Keccak-256 of an event signature: the topic0 a log carries.
DEPOSIT_TOPIC = "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7"
WITHDRAW_TOPIC = "0xfbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db"

# The plain two-argument forms some vaults use instead.
DEPOSIT_TOPIC_SIMPLE = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
WITHDRAW_TOPIC_SIMPLE = "0x884edad9ce6fa2440d8a54cc123490eb96d2768479d49ff9c7366125a9424364"

DEPOSIT_TOPICS = (DEPOSIT_TOPIC, DEPOSIT_TOPIC_SIMPLE)
WITHDRAW_TOPICS = (WITHDRAW_TOPIC, WITHDRAW_TOPIC_SIMPLE)

# The functions a vault must expose.
VAULT_FUNCTIONS: Tuple[str, ...] = (
    "deposit", "mint", "withdraw", "redeem", "totalAssets", "totalSupply",
    "convertToShares", "convertToAssets", "asset", "balanceOf",
    "maxDeposit", "maxMint", "maxWithdraw", "maxRedeem",
)

# The functions that make a vault a vault rather than a token.
VAULT_CORE: Tuple[str, ...] = ("deposit", "withdraw", "totalAssets", "asset")

# A contract that holds value and takes deposits is worth auditing.
# A contract that only has a name and a symbol is not.
MIN_VAULT_FUNCTIONS = 4

_CONTRACT = re.compile(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)")
_FUNCTION = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
# A public state variable auto-generates a getter of the same name, so
# `address public asset;` really does expose asset().  Solidity writes
# the type first, then the visibility, then the name.
_TYPE = r"(?:[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\])*)"
_PUBLIC_VAR = re.compile(
    _TYPE + r"\s+public(?:\s*\([^)]*\))?\s+(?:immutable\s+|constant\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*[;=]")
_ADDRESS = re.compile(r"0x[a-fA-F0-9]{40}")


def functions_in_source(source: str) -> List[str]:
    """The public function names a Solidity source declares.

    Public state variables count, because Solidity gives each one a
    getter: a vault that declares `address public asset;` really does
    expose asset().
    """
    if not source:
        return []
    body = re.sub(r"//.*?$|/\*.*?\*/", " ", source, flags=re.DOTALL | re.MULTILINE)
    names = set(_FUNCTION.findall(body))
    names.update(_PUBLIC_VAR.findall(body))
    return sorted(names)


def contract_name_in_source(source: str) -> Optional[str]:
    """The first contract declared in a source blob."""
    if not source:
        return None
    body = re.sub(r"//.*?$|/\*.*?\*/", " ", source, flags=re.DOTALL | re.MULTILINE)
    match = _CONTRACT.search(body)
    return match.group(1) if match else None


def classify_source(source: str) -> Dict[str, Any]:
    """Decide, from source alone, whether this looks like a vault.

    A vault is a contract that takes deposits, pays out on withdrawal,
    and can price a share.  Anything missing one of those is not a
    vault, and the missing piece is named so the caller can say why.
    """
    functions = functions_in_source(source)
    present = [name for name in VAULT_FUNCTIONS if name in functions]
    core = [name for name in VAULT_CORE if name in functions]
    missing = [name for name in VAULT_CORE if name not in functions]
    return {
        "functions": functions,
        "vault_functions": present,
        "core_present": core,
        "core_missing": missing,
        "is_vault": len(core) >= 3 and len(present) >= MIN_VAULT_FUNCTIONS,
        "contract_name": contract_name_in_source(source),
    }


def addresses_in_source(source: str) -> List[str]:
    """Every address literal in a source blob."""
    if not source:
        return []
    return sorted(set(_ADDRESS.findall(source)))


def classify_logs(entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarise a page of logs into the contracts that emitted them.

    Each address is a candidate.  The counts are the evidence: a
    contract that has never taken a deposit is not a vault that anyone
    has used, and a contract that took deposits and paid withdrawals
    is one that has.
    """
    deposits: Dict[str, int] = {}
    withdrawals: Dict[str, int] = {}
    first_seen: Dict[str, int] = {}
    last_seen: Dict[str, int] = {}
    for entry in entries or []:
        address = str(entry.get("address") or "").lower()
        if not address:
            continue
        topics = entry.get("topics") or []
        topic0 = str(topics[0]).lower() if topics else ""
        raw_block = entry.get("blockNumber")
        try:
            block = int(raw_block, 16) if isinstance(raw_block, str) \
                else int(raw_block or 0)
        except (TypeError, ValueError):
            block = 0
        if topic0 in DEPOSIT_TOPICS:
            deposits[address] = deposits.get(address, 0) + 1
        elif topic0 in WITHDRAW_TOPICS:
            withdrawals[address] = withdrawals.get(address, 0) + 1
        else:
            continue
        if address not in first_seen or block < first_seen[address]:
            first_seen[address] = block
        if address not in last_seen or block > last_seen[address]:
            last_seen[address] = block

    candidates: List[Dict[str, Any]] = []
    for address in set(deposits) | set(withdrawals):
        candidates.append({
            "address": address,
            "deposits": deposits.get(address, 0),
            "withdrawals": withdrawals.get(address, 0),
            "first_block": first_seen.get(address),
            "last_block": last_seen.get(address),
        })
    candidates.sort(key=lambda row: (row["deposits"], row["withdrawals"]),
                    reverse=True)
    return {
        "candidates": candidates,
        "deposits": sum(deposits.values()),
        "withdrawals": sum(withdrawals.values()),
        "contracts": len(candidates),
    }


def score_candidate(candidate: Dict[str, Any],
                    source_classification: Optional[Dict[str, Any]] = None
                    ) -> Dict[str, Any]:
    """Score one candidate on the signals it has earned.

    A candidate that emitted vault events has shown the behaviour; a
    candidate whose verified source declares the vault interface has
    shown the code.  Either alone is a lead.  Both together is a
    finding, and the two arrive by different routes.
    """
    signals: List[str] = []
    deposits = int(candidate.get("deposits") or 0)
    withdrawals = int(candidate.get("withdrawals") or 0)
    if deposits > 0:
        signals.append("S5_PERMISSIONLESS_ENTRY")
    if withdrawals > 0:
        signals.append("S2_VALUE_SINK")
    classification = source_classification or {}
    if classification.get("is_vault"):
        signals.append("S1_DISPATCH")
        signals.append("S6_STATIC_DEFECT")
    if deposits > 0 and withdrawals > 0:
        signals.append("S4_VAULTS_VALUE")
    channels: List[str] = []
    if deposits or withdrawals:
        channels.append("onchain")
    if classification.get("is_vault"):
        channels.append("code")
    return {
        "address": candidate.get("address"),
        "signals": sorted(set(signals)),
        "channels": channels,
        "deposits": deposits,
        "withdrawals": withdrawals,
        "source": classification,
    }
