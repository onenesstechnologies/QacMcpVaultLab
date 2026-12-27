"""An independent read of a vault dispatch table.

The audit engine has its own selector table and its own matcher.  This
one has its own table, its own Keccak and its own matcher: the audit
engine searches the bytecode for a selector as a substring, and this
module walks the bytecode and reads the PUSH4 immediates properly.

Where the two agree, the dispatch table was read twice, by two
implementations that share nothing.  That is what makes the witness
channel worth having.

Nothing in this package may import the audit engine.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Tuple

from .keccak import keccak256_hex

# The vault interface, as signatures.  The selectors are computed here
# with this package's own Keccak, not copied from the audit engine.
VAULT_SIGNATURES: Tuple[str, ...] = (
    "deposit(uint256,address)",
    "mint(uint256,address)",
    "withdraw(uint256,address,address)",
    "redeem(uint256,address,address)",
    "totalAssets()",
    "convertToShares(uint256)",
    "convertToAssets(uint256)",
    "maxDeposit(address)",
    "maxWithdraw(address)",
    "asset()",
    "totalSupply()",
    "balanceOf(address)",
    "owner()",
    "curator()",
    "feeRecipient()",
)

# The four that make a vault a vault rather than a token.
CORE_SIGNATURES: Tuple[str, ...] = (
    "deposit(uint256,address)",
    "withdraw(uint256,address,address)",
    "totalAssets()",
    "asset()",
)


def selectors() -> Dict[str, str]:
    """The selector of every signature, computed with this Keccak."""
    return {name: keccak256_hex(name.encode())[:10]
            for name in VAULT_SIGNATURES}


def push4_immediates(bytecode: str) -> List[str]:
    """Every PUSH4 immediate in a bytecode, read by walking the opcodes.

    PUSH4 is 0x63 followed by four bytes.  Walking the code is slower
    than a substring search and much more honest: a selector that only
    appears inside a data blob is not a selector the contract
    dispatches on.
    """
    if not bytecode:
        return []
    body = bytecode[2:] if bytecode.startswith("0x") else bytecode
    if len(body) % 2:
        body = body[:-1]
    try:
        raw = bytes.fromhex(body)
    except ValueError:
        return []
    found: List[str] = []
    index = 0
    while index < len(raw):
        opcode = raw[index]
        if opcode == 0x63 and index + 5 <= len(raw):
            found.append("0x" + raw[index + 1:index + 5].hex())
            index += 5
            continue
        if 0x60 <= opcode <= 0x7F:
            width = opcode - 0x5F
            index += 1 + width
            continue
        index += 1
    return found


def scan(bytecode: str) -> Dict[str, Any]:
    """Read the vault dispatch table out of a deployed bytecode.

    The result names the selectors that are present, the core ones that
    were found, and a digest over the table so two reads of the same
    code can be compared.
    """
    table = selectors()
    immediates = set(push4_immediates(bytecode))
    matched = {name: selector for name, selector in table.items()
               if selector in immediates}
    core_found = [name for name in CORE_SIGNATURES if name in matched]
    core_missing = [name for name in CORE_SIGNATURES if name not in matched]
    body = ",".join("%s:%s" % (name, selector)
                     for name, selector in sorted(matched.items()))
    return {
        "matched": matched,
        "core_found": core_found,
        "core_missing": core_missing,
        "is_vault": len(core_found) >= 3,
        "push4_count": len(immediates),
        "digest": "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
