"""Toolchain invocation: forge, solc and cargo.

Everything runs read-only where the tool allows it, inside a timeout,
and every result records which binary produced it.  A missing toolchain
is reported as missing, never as a pass.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Sequence


def _which(binary: str) -> Optional[str]:
    return shutil.which(binary)


def available(binary: str) -> bool:
    return _which(binary) is not None


def run(cmd: Sequence[str], cwd: Optional[str] = None,
        timeout: float = 600.0) -> Dict[str, Any]:
    """Run a command and return a normalised result."""
    exe = cmd[0]
    if not available(exe):
        return {"ok": False, "skipped": True, "reason": "%s not found" % exe,
                "command": list(cmd), "stdout": "", "stderr": "", "returncode": None}
    try:
        proc = subprocess.run(list(cmd), cwd=cwd, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "skipped": False, "reason": "timed out after %ss" % timeout,
                "command": list(cmd), "stdout": "", "stderr": "", "returncode": None}
    except OSError as exc:
        return {"ok": False, "skipped": False, "reason": str(exc),
                "command": list(cmd), "stdout": "", "stderr": "", "returncode": None}
    return {
        "ok": proc.returncode == 0,
        "skipped": False,
        "reason": None if proc.returncode == 0 else "exit code %d" % proc.returncode,
        "command": list(cmd),
        "stdout": proc.stdout[-20000:],
        "stderr": proc.stderr[-20000:],
        "returncode": proc.returncode,
    }


def forge_build(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    """Compile the Solidity project with forge."""
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "forge"}
    return run(["forge", "build", "--force"], cwd=root, timeout=timeout)


def forge_test(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "forge"}
    return run(["forge", "test", "-vv"], cwd=root, timeout=timeout)


def forge_sizes(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    """Contract sizes: a vault over the 24KB limit cannot be deployed."""
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "forge"}
    return run(["forge", "build", "--sizes"], cwd=root, timeout=timeout)


def solc_version() -> Dict[str, Any]:
    result = run(["solc", "--version"], timeout=60.0)
    result["tool"] = "solc"
    return result


def cargo_build(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    """Compile the Rust project with cargo."""
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "cargo"}
    if not os.path.exists(os.path.join(root, "Cargo.toml")):
        return {"ok": False, "skipped": True, "reason": "no Cargo.toml",
                "tool": "cargo"}
    return run(["cargo", "build", "--all-targets"], cwd=root, timeout=timeout)


def cargo_check(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "cargo"}
    if not os.path.exists(os.path.join(root, "Cargo.toml")):
        return {"ok": False, "skipped": True, "reason": "no Cargo.toml",
                "tool": "cargo"}
    return run(["cargo", "check", "--all-targets"], cwd=root, timeout=timeout)


def cargo_audit(root: str, timeout: float = 900.0) -> Dict[str, Any]:
    if not os.path.isdir(root):
        return {"ok": False, "skipped": True, "reason": "repo path not found",
                "tool": "cargo"}
    if not available("cargo-audit"):
        return {"ok": False, "skipped": True, "reason": "cargo-audit not installed",
                "tool": "cargo-audit"}
    return run(["cargo", "audit"], cwd=root, timeout=timeout)


def toolchain_report(root: Optional[str]) -> List[Dict[str, Any]]:
    """What the host can actually do, so gaps are recorded rather than hidden."""
    report = [
        {"tool": "forge", "available": available("forge")},
        {"tool": "solc", "available": available("solc")},
        {"tool": "cargo", "available": available("cargo")},
        {"tool": "rustc", "available": available("rustc")},
        {"tool": "openclaw", "available": available("openclaw")},
    ]
    if root and os.path.isdir(root):
        has_sol = os.path.exists(os.path.join(root, "foundry.toml"))
        has_rust = os.path.exists(os.path.join(root, "Cargo.toml"))
        report.append({"tool": "project", "available": True,
                       "detail": {"foundry": has_sol, "cargo": has_rust}})
    return report