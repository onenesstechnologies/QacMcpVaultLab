"""The audit pipeline.

One target in, one auditable run out.  The pipeline never decides a
verdict on its own: it produces gates, findings and drops, and the
service scores them.

    collect    -> bytecode (quorum RPC), source (local tree)
    funnel     -> gate0, gate0b, gate_v2, census
    analyse    -> static rules, toolchain build
    report     -> findings with signals, drops with letters
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from . import gate, static, toolchain

# Which signals the funnel itself can support, without a source read.
GATE_SIGNALS = {
    "S1_DISPATCH": 12,
    "S2_VALUE_SINK": 18,
    "S3_CONTROLLER": 10,
    "S4_VAULTS_VALUE": 15,
    "S5_PERMISSIONLESS_ENTRY": 12,
}


def _int_from_hex(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value)
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def collect(target: Dict[str, Any], rpc: Optional[Any] = None) -> Dict[str, Any]:
    """Gather what can be read about a target."""
    out: Dict[str, Any] = {
        "bytecode": None,
        "code_quorum": None,
        "total_assets": None,
        "supply": None,
        "reads": [],
    }
    address = target.get("address")
    if rpc is not None and address and getattr(rpc, "configured", False):
        code = rpc.code(address)
        out["code_quorum"] = {
            "ok": code.get("ok"),
            "quorum": code.get("quorum"),
            "providers": code.get("providers", []),
            "block": code.get("block"),
        }
        out["reads"].append({"read": "eth_getCode", "ok": code.get("ok"),
                             "quorum": code.get("quorum")})
        if code.get("ok"):
            out["bytecode"] = code.get("result")

        supply = rpc.total_supply(address)
        out["reads"].append({"read": "totalSupply", "ok": supply.get("ok"),
                             "quorum": supply.get("quorum")})
        if supply.get("ok"):
            out["supply"] = _int_from_hex(supply.get("result"))
    return out


def _value_signals(gate_result: Dict[str, Any]) -> List[str]:
    signals: List[str] = []
    for check in gate_result.get("detail", {}).get("checks", []):
        if check.get("pass"):
            signals.append(check["signal"])
    return signals


def run(target: Dict[str, Any], rpc: Optional[Any] = None,
        repo_path: Optional[str] = None,
        timeout: float = 900.0) -> Dict[str, Any]:
    """Run the whole funnel over one target."""
    gates: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    drops: List[Dict[str, Any]] = []

    repo = repo_path or target.get("repo_path") or ""
    observed = collect(target, rpc)
    bytecode = observed.get("bytecode")
    chain_reachable = bool(observed.get("code_quorum", {}).get("ok")) if \
        observed.get("code_quorum") else False

    # --- the funnel ------------------------------------------------------
    # A wall in the funnel kills the on-chain claim, not the audit.  The
    # source is still read, because a defect in the code is a defect
    # whether or not the chain can be reached today.
    if rpc is not None and not getattr(rpc, "configured", False):
        # No chain to ask.  That is a freshness problem, not an authority
        # problem, and saying otherwise would put a wrong letter in the
        # drop log.
        drops.append({
            "letter": "A4",
            "stage": "chain",
            "reason": "no chain observation available: the rpc quorum is "
                      "not configured or did not reach quorum",
            "detail": {"code_quorum": observed.get("code_quorum"),
                       "reads": observed.get("reads", [])},
        })
    else:
        g0 = gate.gate0(bytecode)
        gates.append(g0)
        if g0["verdict"] != "PASS":
            drops.append({"letter": g0.get("letter") or "A1", "stage": "gate0",
                          "reason": g0["reason"], "detail": g0.get("detail", {})})
        else:
            g0b = gate.gate0b(bytecode)
            gates.append(g0b)
            if g0b["verdict"] != "PASS":
                drops.append({"letter": g0b.get("letter") or "A1", "stage": "gate0b",
                              "reason": g0b["reason"], "detail": g0b.get("detail", {})})
            else:
                gv2 = gate.gate_v2(bytecode, total_assets=observed.get("total_assets"),
                                   permissionless=True)
                gates.append(gv2)
                if gv2["verdict"] != "PASS":
                    drops.append({"letter": gv2.get("letter") or "A3", "stage": "gate_v2",
                                  "reason": gv2["reason"], "detail": gv2.get("detail", {})})
                else:
                    signals = _value_signals(gv2)
                    findings.append({
                        "title": "Vault V2 dispatch present with a readable value sink",
                        "category": "vault-structure",
                        "severity": "INFO",
                        "signals": signals,
                        "channel": "onchain",
                        "evidence": {
                            "gates": [g.get("gate") for g in gates],
                            "checks": gv2.get("detail", {}).get("checks", []),
                            "code_quorum": observed.get("code_quorum"),
                        },
                    })

                census = gate.census(bytecode)
                gates.append(census)
                if census["verdict"] == "PASS":
                    findings.append({
                        "title": "Deployed dispatch table enumerated",
                        "category": "census",
                        "severity": "INFO",
                        "signals": ["S1_DISPATCH"],
                        "channel": "onchain",
                        "evidence": {
                            "selectors": census["detail"]["selectors"],
                            "sinks": census["detail"]["sinks"],
                            "digest": gate.selector_fingerprint(census["detail"]["selectors"]),
                        },
                    })
        signals = _value_signals(gv2)
        findings.append({
            "title": "Vault V2 dispatch present with a readable value sink",
            "category": "vault-structure",
            "severity": "INFO",
            "signals": signals,
            "channel": "onchain",
            "evidence": {
                "gates": [g.get("gate") for g in gates],
                "checks": gv2.get("detail", {}).get("checks", []),
                "code_quorum": observed.get("code_quorum"),
            },
        })

    census = gate.census(bytecode)
    gates.append(census)
    if census["verdict"] == "PASS":
        findings.append({
            "title": "Deployed dispatch table enumerated",
            "category": "census",
            "severity": "INFO",
            "signals": ["S1_DISPATCH"],
            "channel": "onchain",
            "evidence": {
                "selectors": census["detail"]["selectors"],
                "sinks": census["detail"]["sinks"],
                "digest": gate.selector_fingerprint(census["detail"]["selectors"]),
            },
        })

    # --- source analysis -------------------------------------------------
    if repo and os.path.isdir(repo):
        source_findings = static.scan_tree(repo)
        for item in source_findings:
            findings.append({
                "title": item["title"],
                "category": item["category"],
                "severity": item["severity"],
                "signals": item["signals"],
                "channel": "static",
                "evidence": item["evidence"],
            })

        build = _build(repo, timeout)
        if build.get("ok") is False and not build.get("skipped"):
            findings.append({
                "title": "Project does not build",
                "category": "build-failure",
                "severity": "P3",
                "signals": ["S6_STATIC_DEFECT"],
                "channel": "static",
                "evidence": {
                    "tool": build.get("tool"),
                    "reason": build.get("reason"),
                    "stderr": (build.get("stderr") or "")[-2000:],
                },
            })
    else:
        drops.append({"letter": "A2", "stage": "source",
                      "reason": "no source tree available for this target",
                      "detail": {"repo_path": repo or None}})

    return _finish(target, gates, findings, drops, observed, repo)


def _build(repo: str, timeout: float) -> Dict[str, Any]:
    if os.path.exists(os.path.join(repo, "Cargo.toml")):
        result = toolchain.cargo_check(repo, timeout=timeout)
        result["tool"] = "cargo"
        return result
    if os.path.exists(os.path.join(repo, "foundry.toml")):
        result = toolchain.forge_build(repo, timeout=timeout)
        result["tool"] = "forge"
        return result
    return {"ok": False, "skipped": True, "reason": "no recognised project file",
            "tool": None}


def _finish(target: Dict[str, Any], gates: List[Dict[str, Any]],
            findings: List[Dict[str, Any]], drops: List[Dict[str, Any]],
            observed: Dict[str, Any], repo: str) -> Dict[str, Any]:
    return {
        "slot": target.get("slot"),
        "address": target.get("address"),
        "gates": gates,
        "findings": findings,
        "drops": drops,
        "observed": observed,
        "repo_path": repo or None,
        "toolchain": toolchain.toolchain_report(repo or None),
        "passed": any(g.get("verdict") == "PASS" for g in gates),
        "wall": all(g.get("verdict") == "WALL" for g in gates) if gates else True,
    }