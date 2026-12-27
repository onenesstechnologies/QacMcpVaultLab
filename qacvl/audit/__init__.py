"""The audit engine.

This is the half of the laboratory that produces numbers.  The witness
package must never import any of it, so that a check and its
corroboration come from two independent implementations.
"""

from .gate import (VAULT_V2_SELECTORS, SINK_SELECTORS, PERMISSIONLESS_SELECTORS,
                   census, gate0, gate0b, gate_v2, selector_fingerprint)
from .static import scan_file, scan_text, scan_tree, iter_sources
from .toolchain import (cargo_audit, cargo_build, cargo_check, forge_build,
                        forge_sizes, forge_test, run, solc_version,
                        toolchain_report)
from .vaults import (addresses_in_source, classify_logs, classify_source,
                     contract_name_in_source, functions_in_source,
                     score_candidate)

__all__ = [
    "VAULT_V2_SELECTORS", "SINK_SELECTORS", "PERMISSIONLESS_SELECTORS",
    "census", "gate0", "gate0b", "gate_v2", "selector_fingerprint",
    "scan_file", "scan_text", "scan_tree", "iter_sources",
    "cargo_audit", "cargo_build", "cargo_check", "forge_build",
    "forge_sizes", "forge_test", "run", "solc_version", "toolchain_report",
    "addresses_in_source", "classify_logs", "classify_source",
    "contract_name_in_source", "functions_in_source", "score_candidate",
]