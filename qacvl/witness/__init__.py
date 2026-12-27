"""The independent witness.

Nothing in this package may import the audit engine.  The witness exists
to disagree with it.
"""

from .attestation import (address_from_public, canonical_bytes, digest,
                          sign_claim, verify_attestation)
from .keccak import keccak256, keccak256_hex, keccak256_text
from .rpc import RpcWitness, RpcError

__all__ = [
    "address_from_public", "canonical_bytes", "digest", "sign_claim",
    "verify_attestation", "keccak256", "keccak256_hex", "keccak256_text",
    "RpcWitness", "RpcError",
]