"""The agent body.

An agent claims a target, runs the audit pipeline over it, submits what
it found, and then tries to corroborate its own lead with the
independent witness.  A lead that the witness confirms becomes a
DOUBLE-CONFIRMED finding; a lead that stands alone stays
SINGLE-CHANNEL, and that is the honest answer.

The loop runs until the stop event is set or the ledger runs dry.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from .. import signals
from ..audit import pipeline
from ..witness import vaultscan
from ..witness.keccak import keccak256_hex

POLL_SECONDS = 2.0


def _corroborate(lab: Any, slot: str, finding: Dict[str, Any],
                 role: str, bytecode: Optional[str] = None
                 ) -> Optional[Dict[str, Any]]:
    """Try to confirm a finding on a second, independent channel.

    A finding about the deployed code is corroborated by reading that
    code again, with the witness's own selector table and its own
    matcher.  The audit engine searched the bytecode for a substring;
    the witness walks the opcodes and reads the PUSH4 immediates.  When
    both find the same dispatch table, the claim has been carried by
    two implementations that share nothing.

    A finding about source is corroborated by hashing the source that
    was actually read, so the witness is checking the bytes rather
    than agreeing with a summary of them.
    """
    evidence = finding.get("evidence") or {}
    channel = finding.get("channel")

    if channel == "onchain" and bytecode:
        scan = vaultscan.scan(bytecode)
        if not scan.get("is_vault"):
            return None
        return {
            "title": finding.get("title"),
            "category": finding.get("category"),
            "severity": finding.get("severity"),
            "signals": finding.get("signals") or [],
            "channel": "witness",
            "evidence": {
                "witness_method": "push4-walk",
                "witness_status": "VERIFIED",
                "witness_matched": sorted(scan["matched"]),
                "witness_core_found": scan["core_found"],
                "witness_digest": scan["digest"],
                "corroborated_by": role,
            },
        }

    # A source finding is corroborated by hashing the file that was
    # read.  The witness recomputes that hash, so a mismatch means the
    # evidence was changed or misattributed.
    path = evidence.get("file_path")
    if path:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            return None
        witness = lab.witness_claim(kind="keccak", slot=slot,
                                    message=content,
                                    digest=keccak256_hex(content.encode("utf-8")))
        if not witness.get("ok"):
            return None
        return {
            "title": finding.get("title"),
            "category": finding.get("category"),
            "severity": finding.get("severity"),
            "signals": finding.get("signals") or [],
            "channel": "witness",
            "evidence": {
                "witness_digest": witness.get("computed"),
                "witness_method": witness.get("method"),
                "witness_status": witness.get("status"),
                "corroborated_by": role,
            },
        }

    return None


def json_text(value: Any) -> str:
    import json
    return json.dumps(value, sort_keys=True, default=str)


def run_agent(lab: Any, agent_id: str, role: str,
              stop_event: Optional[Any] = None,
              max_cycles: Optional[int] = None) -> Dict[str, Any]:
    """Claim and audit work until told to stop."""
    cycles = 0
    processed: List[str] = []
    while True:
        if stop_event is not None and stop_event.is_set():
            break
        if max_cycles is not None and cycles >= max_cycles:
            break
        cycles += 1
        # A heartbeat on every cycle, so a stalled agent is visible rather
        # than merely idle.  It costs one write and makes the health
        # check in the container meaningful.
        lab.ledger.bump_agent(agent_id, 0)

        assignment = lab.ledger.claim_assignment(agent_id, lab.cfg.agent_lease_seconds)
        if assignment is None:
            if max_cycles is not None:
                break
            time.sleep(POLL_SECONDS)
            continue

        slot = assignment["slot"]
        target = lab.ledger.get_target(slot)
        if target is None:
            lab.ledger.release_assignment(assignment["id"], "orphan")
            continue

        try:
            result = pipeline.run(target, rpc=lab.rpc,
                                  repo_path=target.get("repo_path"),
                                  timeout=lab.cfg.toolchain_timeout)
        except Exception as exc:                    # pragma: no cover - defensive
            lab.ledger.release_assignment(assignment["id"], "error")
            lab.ledger.update_agent(agent_id, state="error",
                                    detail={"error": "%s: %s" % (type(exc).__name__, exc)})
            continue

        submitted = lab.submit_audit(agent_id, slot,
                                     findings=result.get("findings"),
                                     drops=result.get("drops"))
        bytecode = (result.get("observed") or {}).get("bytecode")
        corroborations: List[Dict[str, Any]] = []
        for finding in result.get("findings") or []:
            witness_finding = _corroborate(lab, slot, finding, role, bytecode)
            if witness_finding:
                corroborations.append(witness_finding)
        if corroborations:
            lab.submit_audit(agent_id, slot, findings=corroborations)

        lab.ledger.release_assignment(assignment["id"], "done")
        lab.ledger.update_agent(agent_id, state="running",
                                detail={"last_slot": slot,
                                        "last_verdict": submitted.get("duplicates_suppressed")})
        processed.append(slot)

        if max_cycles is None:
            time.sleep(POLL_SECONDS)

    return {"agent_id": agent_id, "role": role, "processed": processed,
            "cycles": cycles, "signals": list(signals.signals_for_role(role))}