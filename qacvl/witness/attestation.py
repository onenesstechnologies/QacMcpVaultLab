"""Independent attestation of a claim.

A claim produced by the audit engine is a number with a story attached.
To corroborate it, the claim is reduced to a canonical byte string, that
string is hashed with Keccak-256, and the hash is checked against the
digest the engine published.  The engine's own code is never consulted.

This module imports nothing from the audit package, and that is enforced
by tests/test_independence.py.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from .keccak import keccak256
from .secp256k1 import (N, bytes_to_public, private_to_public,
                        public_to_bytes, recover_public, sign, verify)

CANONICAL_FIELDS = (
    "slot", "finding_id", "title", "signals", "channels", "score",
    "tier", "evidence",
)


def canonical_bytes(claim: Dict[str, Any]) -> bytes:
    """Reduce a claim to the exact bytes that get hashed."""
    subset = {key: claim.get(key) for key in CANONICAL_FIELDS if key in claim}
    return json.dumps(subset, sort_keys=True, separators=(",", ":"),
                      default=str).encode("utf-8")


def digest(claim: Dict[str, Any]) -> str:
    return "0x" + keccak256(canonical_bytes(claim)).hex()


def sign_claim(claim: Dict[str, Any], private_key: int) -> Dict[str, Any]:
    """Produce a signed attestation over a claim."""
    message_hash = keccak256(canonical_bytes(claim))
    r, s, recovery_id = sign(message_hash, private_key)
    public = private_to_public(private_key)
    return {
        "digest": "0x" + message_hash.hex(),
        "signature": "0x%064x%064x%02x" % (r, s, recovery_id),
        "public_key": "0x" + public_to_bytes(public, compressed=False).hex(),
        "algorithm": "keccak256+secp256k1",
    }


def verify_attestation(claim: Dict[str, Any], attestation: Dict[str, Any]) -> Dict[str, Any]:
    """Check a published attestation against the claim, independently."""
    result: Dict[str, Any] = {
        "ok": False,
        "digest_matches": False,
        "signature_valid": False,
        "recovered_matches": False,
        "reason": "",
    }
    if not attestation:
        result["reason"] = "no attestation supplied"
        return result
    expected = digest(claim)
    result["digest_matches"] = expected == attestation.get("digest")
    if not result["digest_matches"]:
        result["reason"] = "digest does not match the canonical claim"
        return result

    message_hash = keccak256(canonical_bytes(claim))
    signature = attestation.get("signature", "")
    raw = signature[2:] if signature.startswith("0x") else signature
    if len(raw) != 130:
        result["reason"] = "malformed signature"
        return result
    r = int(raw[0:64], 16)
    s = int(raw[64:128], 16)
    recovery_id = int(raw[128:130], 16)

    public_bytes = attestation.get("public_key", "")
    public_raw = bytes.fromhex(public_bytes[2:] if public_bytes.startswith("0x")
                               else public_bytes)
    try:
        public = bytes_to_public(public_raw)
    except ValueError as exc:
        result["reason"] = "malformed public key: %s" % exc
        return result

    result["signature_valid"] = verify(message_hash, r, s, public)
    if not result["signature_valid"]:
        result["reason"] = "signature does not verify against the public key"
        return result

    recovered = recover_public(message_hash, r, s, recovery_id)
    result["recovered_matches"] = recovered is not None and recovered == public
    if not result["recovered_matches"]:
        result["reason"] = "recovered public key differs"
        return result

    result["ok"] = True
    result["reason"] = "attestation independently verified"
    result["digest"] = expected
    return result


def address_from_public(public_bytes: bytes) -> str:
    """Ethereum address from an uncompressed public key."""
    body = public_bytes[1:] if public_bytes[:1] == b"\x04" else public_bytes
    return "0x" + keccak256(body)[-20:].hex()