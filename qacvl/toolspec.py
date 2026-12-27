"""The tool surface, declared once.

`protocol/vault_tools.json` is generated from this module, the MCP server
registers from this module, and tests/test_manifest.py fails if the two
drift apart.  There is no second place to update.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from . import signals

SERVICE = "qac-vault-lab"
PROTOCOL = "qac-vault-lab/1"


def _t(name: str, summary: str, params: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": name, "summary": summary, "params": params, "returns": "object"}


_FINDING = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "category": {"type": "string"},
        "severity": {"type": "string", "enum": ["P1", "P2", "P3", "P4", "INFO"]},
        "signals": {"type": "array", "items": {"type": "string"}},
        "channel": {"type": "string", "enum": list(signals.CHANNELS)},
        "evidence": {"type": "object"},
        "letter": {"type": "string", "enum": list(signals.GATE_LETTERS)},
    },
    "required": ["title", "signals", "channel"],
}

_DROP = {
    "type": "object",
    "properties": {
        "letter": {"type": "string", "enum": list(signals.GATE_LETTERS)},
        "stage": {"type": "string"},
        "reason": {"type": "string"},
        "detail": {"type": "object"},
    },
    "required": ["letter", "reason"],
}

TOOLS: List[Dict[str, Any]] = [
    _t("spawn_agent",
       "Start isolated audit agents from the role pool and return their handles.",
       {"role": {"type": "string", "enum": signals.role_pool()},
        "count": {"type": "integer", "minimum": 1, "maximum": 8, "default": 1}}),
    _t("list_agents",
       "List the fleet: role, state, container, heartbeat and call count.",
       {}),
    _t("stop_agent",
       "Stop one agent and release whatever it held.",
       {"agent_id": {"type": "string"}}),
    _t("register_target",
       "Register a vault target as slot, address and optional pubkey.",
       {"slot": {"type": "string"},
        "address": {"type": "string"},
        "pubkey": {"type": "string"},
        "chain": {"type": "string", "default": "bsc"},
        "label": {"type": "string"},
        "repo_path": {"type": "string"},
        "source": {"type": "string"}}),
    _t("list_targets",
       "List registered targets with their audit state.",
       {"slot": {"type": "string"}}),
    _t("assign_target",
       "Lease a target to an agent, or to any free agent if none is named.",
       {"slot": {"type": "string"},
        "agent_id": {"type": "string"},
        "lease_seconds": {"type": "integer", "default": 900}}),
    _t("submit_audit",
       "Submit findings and drop records for a target; duplicates are merged.",
       {"agent_id": {"type": "string"},
        "slot": {"type": "string"},
        "findings": {"type": "array", "items": _FINDING},
        "drops": {"type": "array", "items": _DROP}}),
    _t("list_findings",
       "List findings, optionally filtered by slot, tier or status.",
       {"slot": {"type": "string"},
        "tier": {"type": "string", "enum": list(signals.TIERS)},
        "status": {"type": "string"},
        "limit": {"type": "integer", "default": 100}}),
    _t("find_vaults",
       "Find vault contracts on the chain from the events they emit.",
       {"limit": {"type": "integer", "default": 10, "maximum": 100},
        "from_block": {"type": "integer"},
        "to_block": {"type": "integer"},
        "include_source": {"type": "boolean", "default": True},
        "chain": {"type": "string"}}),
    _t("fetch_source",
       "Fetch a target's verified source and store it for analysis.",
       {"slot": {"type": "string"},
        "address": {"type": "string"},
        "chain": {"type": "string"}}),
    _t("adjudicate_finding",
       "Re-score a finding from its observations and state its tier.",
       {"finding_id": {"type": "string"}}),
    _t("why_survived",
       "Explain a survivor: which gates passed, which drops killed the rest.",
       {"slot": {"type": "string"},
        "finding_id": {"type": "string"}}),
    _t("run_static_analysis",
       "Run the source checks for a target and record the findings they support.",
       {"slot": {"type": "string"},
        "repo_path": {"type": "string"},
        "files": {"type": "array", "items": {"type": "string"}},
        "submit": {"type": "boolean", "default": True}}),
    _t("witness_claim",
       "Check a claim with the independent witness: keccak, secp256k1 or chain read.",
       {"kind": {"type": "string",
                 "enum": ["keccak", "secp256k1", "onchain", "supply", "balance"]},
        "finding_id": {"type": "string"},
        "slot": {"type": "string"},
        "address": {"type": "string"},
        "message": {"type": "string"},
        "digest": {"type": "string"},
        "payload": {"type": "object"},
        "signature": {"type": "string"},
        "public_key": {"type": "string"},
        "expected": {"type": "string"}}),
    _t("get_verdict",
       "Return the verdict for a target, or for the whole campaign.",
       {"slot": {"type": "string"}}),
    _t("campaign_status",
       "Fleet, coverage, tier counts and the open work.",
       {}),
    _t("board",
       "The persistent board: findings, observations, claims and gate drops.",
       {"slot": {"type": "string"},
        "limit": {"type": "integer", "default": 50}}),
    _t("ledger_stats",
       "Row counts and disk footprint of the ledger.",
       {}),
    _t("checkpoint",
       "Take a checkpoint and return its marker.",
       {}),
    _t("rollback",
       "Undo every operation recorded after a checkpoint.",
       {"marker": {"type": "integer"}}),
    _t("export_report",
       "Write a bounty-ready report for a target and return its path.",
       {"slot": {"type": "string"},
        "path": {"type": "string"}}),
    _t("reset_workspace",
       "Clear the ledger. Requires confirm=true.",
       {"confirm": {"type": "boolean", "default": False}}),
]
TOOLS.append(_t("claim_work",
    "Claim an audit assignment for an agent and return the target plus its brief.",
    {"agent_id": {"type": "string"},
     "role": {"type": "string", "enum": signals.role_pool()},
     "max_items": {"type": "integer", "default": 1, "maximum": 8}}))
TOOLS.append(_t("agent_heartbeat",
    "Report agent liveness and the work it is holding.",
    {"agent_id": {"type": "string"},
     "status": {"type": "string"},
     "detail": {"type": "object"}}))


def manifest() -> Dict[str, Any]:
    return {
        "service": SERVICE,
        "version": "0.1.0",
        "protocol": PROTOCOL,
        "description": (
            "Orchestrates isolated agents to audit Solidity and Rust vault "
            "contracts for security bounties, and publishes evidence-tiered "
            "verdicts."
        ),
        "signals": signals.describe(),
        "tools": TOOLS,
        "tool_count": len(TOOLS),
    }


def write_manifest(path: str) -> str:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = json.dumps(manifest(), indent=2, sort_keys=False) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return path

if __name__ == "__main__":
    import sys

    destination = sys.argv[1] if len(sys.argv) > 1 else "protocol/vault_tools.json"
    written = write_manifest(destination)
    print("wrote %s (%d tools)" % (written, len(TOOLS)))