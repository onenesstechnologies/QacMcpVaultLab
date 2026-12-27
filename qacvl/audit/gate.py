"""The admission funnel.

    gate0     -> is there a contract at all
    gate0b    -> does it dispatch like a Vault V2
    gate_v2   -> does it hold value, expose a sink, admit a caller
    census    -> enumerate what is actually there

Each gate answers with a verdict and, when it refuses, a letter.  The
letter is the cheapest killing fact, and it is written to the ledger so
that a survivor can be explained later.

    A1 authority   who can call the sink
    A2 price       what the shares are worth
    A3 entry       who can enter at all
    A4 freshness   is the state current

The selectors below are real: each one is the first four bytes of the
Keccak-256 hash of the function signature.  They are verified by
tests/test_gate.py, so a typo here fails the build rather than quietly
narrowing the funnel.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

# Vault V2 style entry points and the sinks that move value.
VAULT_V2_SELECTORS = {
    "deposit(uint256,address)": "0x6e553f65",
    "mint(uint256,address)": "0x94bf804d",
    "withdraw(uint256,address,address)": "0xb460af94",
    "redeem(uint256,address,address)": "0xba087652",
    "totalAssets()": "0x01e1d114",
    "convertToShares(uint256)": "0xc6e6f592",
    "convertToAssets(uint256)": "0x07a2d13a",
    "maxDeposit(address)": "0x402d267d",
    "maxWithdraw(address)": "0xce96cb77",
    "maxRedeem(address)": "0xd905777e",
    "curator()": "0xe66f53b7",
    "pendingCurator()": "0x9009e7dd",
    "owner()": "0x8da5cb5b",
    "fee()": "0xddca3f43",
    "feeRecipient()": "0x46904840",
    "asset()": "0x38d52e0f",
    "totalSupply()": "0x18160ddd",
    "balanceOf(address)": "0x70a08231",
}

# Sinks: a call that can move value out.
SINK_SELECTORS = {
    "withdraw(uint256,address,address)": "0xb460af94",
    "redeem(uint256,address,address)": "0xba087652",
    "transfer(address,uint256)": "0xa9059cbb",
    "transferFrom(address,address,uint256)": "0x23b872dd",
    "approve(address,uint256)": "0x095ea7b3",
    "withdrawTo(address,uint256)": "0x205c2878",
    "emergencyWithdraw(uint256)": "0x5312ea8e",
    "sweep(address)": "0x01681a62",
}

PERMISSIONLESS_SELECTORS = {
    "deposit(uint256,address)": "0x6e553f65",
    "mint(uint256,address)": "0x94bf804d",
    "redeem(uint256,address,address)": "0xba087652",
}


def _hits(bytecode: Optional[str], selector: str) -> bool:
    """Is this selector present in the bytecode?

    The bytecode carries a selector as a PUSH4 immediate: the 0x63
    opcode followed by the four bytes.  Both the bare hex and the
    0x-prefixed form are accepted so the table can be read either way.
    """
    if not bytecode:
        return False
    body = bytecode.lower().replace("0x", "")
    return selector.lower().replace("0x", "") in body


def gate0(bytecode: Optional[str]) -> Dict[str, Any]:
    """Is there contract code at this address at all?"""
    if not bytecode:
        return {"gate": "gate0", "verdict": "WALL", "letter": "A1",
                "reason": "no bytecode at address",
                "detail": {"bytecode_len": 0}}
    body = bytecode[2:] if bytecode.startswith("0x") else bytecode
    if len(body) < 4:
        return {"gate": "gate0", "verdict": "WALL", "letter": "A1",
                "reason": "address holds too little code to be a vault",
                "detail": {"bytecode_len": len(body)}}
    return {"gate": "gate0", "verdict": "PASS", "letter": None,
            "reason": "contract code present",
            "detail": {"bytecode_len": len(body)}}


def gate0b(bytecode: Optional[str]) -> Dict[str, Any]:
    """Does the bytecode dispatch like a Vault V2?"""
    found = [name for name, sel in VAULT_V2_SELECTORS.items()
             if _hits(bytecode, sel)]
    key = {"deposit(uint256,address)", "withdraw(uint256,address,address)",
           "totalAssets()", "asset()"}
    required = key.intersection(found)
    if len(required) < 3:
        return {"gate": "gate0b", "verdict": "WALL", "letter": "A1",
                "reason": "dispatch table does not look like a Vault V2",
                "detail": {"matched": sorted(found),
                           "required_misses": sorted(key - required)}}
    return {"gate": "gate0b", "verdict": "PASS", "letter": None,
            "reason": "Vault V2 dispatch table present",
            "detail": {"matched": sorted(found), "required_hits": sorted(required)}}


def gate_v2(bytecode: Optional[str], total_assets: Optional[int] = None,
            has_sink: Optional[bool] = None,
            permissionless: Optional[bool] = None) -> Dict[str, Any]:
    """The sink-role gate.

    S1 a real Vault V2 dispatch table
    S2 at least one readable value sink
    S3 curator or owner controlled sinks are readable, and the controller
       is identified
    S4 the vault holds value
    S5 permissionless entry
    """
    checks: List[Dict[str, Any]] = []
    matched_sinks = [n for n, s in SINK_SELECTORS.items() if _hits(bytecode, s)]
    matched_entry = [n for n, s in PERMISSIONLESS_SELECTORS.items()
                     if _hits(bytecode, s)]

    s1 = gate0b(bytecode)
    checks.append({"signal": "S1_DISPATCH", "pass": s1["verdict"] == "PASS",
                   "detail": s1.get("detail", {})})

    sink_ok = has_sink if has_sink is not None else bool(matched_sinks)
    checks.append({"signal": "S2_VALUE_SINK", "pass": bool(sink_ok),
                   "detail": {"sinks": matched_sinks}})

    controller = _controller_selectors(bytecode or "")
    s3 = bool(controller) and bool(matched_sinks)
    checks.append({"signal": "S3_CONTROLLER", "pass": s3,
                   "detail": {"controller_selectors": controller,
                              "sinks": matched_sinks}})

    value_ok = bool(total_assets and total_assets > 0)
    checks.append({"signal": "S4_VAULTS_VALUE", "pass": value_ok,
                   "detail": {"total_assets": total_assets}})

    entry_ok = permissionless if permissionless is not None else bool(matched_entry)
    checks.append({"signal": "S5_PERMISSIONLESS_ENTRY", "pass": bool(entry_ok),
                   "detail": {"entry_points": matched_entry}})

    failures = [c for c in checks if not c["pass"]]
    if not failures:
        return {"gate": "gate_v2", "verdict": "PASS", "letter": None,
                "reason": "all five sink-role checks passed",
                "detail": {"checks": checks}}

    # Cheapest killing fact first: authority, then price, then entry.
    failed_signals = {c["signal"] for c in failures}
    letter = "A3"
    reason = "permissionless entry could not be established"
    if "S3_CONTROLLER" in failed_signals:
        letter = "A1"
        reason = "no identified controller over a readable sink"
    elif "S2_VALUE_SINK" in failed_signals or "S4_VAULTS_VALUE" in failed_signals:
        letter = "A2"
        reason = "the vault holds no value behind a readable sink"
    return {"gate": "gate_v2", "verdict": "WALL", "letter": letter,
            "reason": reason, "detail": {"checks": checks}}


def _controller_selectors(bytecode: str) -> List[str]:
    names = []
    for name in ("curator()", "pendingCurator()", "owner()", "feeRecipient()"):
        if _hits(bytecode, VAULT_V2_SELECTORS[name]):
            names.append(name)
    return names


def census(bytecode: Optional[str]) -> Dict[str, Any]:
    """Enumerate the selectors actually present in the deployed code."""
    present = {}
    for name, sel in VAULT_V2_SELECTORS.items():
        if _hits(bytecode, sel):
            present[name] = sel
    sinks = {n: s for n, s in SINK_SELECTORS.items() if _hits(bytecode, s)}
    return {
        "gate": "census",
        "verdict": "PASS" if present else "WALL",
        "letter": None if present else "A1",
        "reason": "enumerated %d vault selectors and %d sinks"
                  % (len(present), len(sinks)),
        "detail": {"selectors": present, "sinks": sinks},
    }


def selector_fingerprint(selectors: Dict[str, str]) -> str:
    """A stable fingerprint of a dispatch table, for the report.

    Plain SHA-256, not Keccak: the audit engine stays clear of the
    witness implementation so the independence test can be strict.
    """
    body = ",".join("%s:%s" % (k, v) for k, v in sorted(selectors.items()))
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()