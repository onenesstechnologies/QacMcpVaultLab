"""QAC Vault Lab.

An MCP server that orchestrates a fleet of isolated audit agents against
Solidity and Rust vault contracts, keeps a durable evidence ledger, and
publishes verdicts that name the channel that carried them.

Layering (deliberate):
    server.py  -> transport shell only (FastMCP, routes, auth)
    service.py -> behaviour, callable without any transport
    ledger.py  -> durable state (SQLite, WAL, RLock)
    audit/     -> the engine that produces numbers
    witness/   -> the independent engine that checks them

The witness package must never import the audit package.  That boundary is
what makes a DOUBLE-CONFIRMED verdict mean anything, and it is enforced by
tests/test_independence.py.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
