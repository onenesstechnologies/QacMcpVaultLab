"""Static checks over Solidity and Rust source.

These are the checks the toolchain role runs.  They are deliberately
shallow: a pattern match that flags a risk is a lead, not a verdict.
A lead earns S6_STATIC_DEFECT and nothing more until a second channel
confirms it.  The engine that runs these must not be the engine that
verifies them.

Each check returns a Finding-shaped dict:
    {title, category, severity, signals, channel, evidence}
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional

SOLIDITY_EXT = {".sol"}
RUST_EXT = {".rs"}

# (rule_id, title, category, severity, signals, regex, advice)
_SOLIDITY_RULES = [
    ("SOL-001", "Unchecked external call return value",
     "unchecked-call", "P2", ["S6_STATIC_DEFECT"],
     r"\.call\{?[^}]*\}?\s*\(\s*[^;]*\)\s*;",
     "Check the boolean returned by the low-level call."),
    ("SOL-002", "delegatecall to a user-supplied address",
     "delegatecall", "P2", ["S2_VALUE_SINK", "S6_STATIC_DEFECT"],
     r"delegatecall\s*\(\s*(?![\"'])(?!0x)[A-Za-z_][A-Za-z0-9_.\[\]]*\s*,",
     "delegatecall forwards execution; the target must not be caller controlled."),
    ("SOL-003", "tx.origin used for authorisation",
     "auth", "P2", ["S3_CONTROLLER", "S6_STATIC_DEFECT"],
     r"\btx\.origin\b",
     "tx.origin ignores the immediate caller and is phishing-prone."),
    ("SOL-004", "selfdestruct reachable",
     "selfdestruct", "P2", ["S2_VALUE_SINK", "S6_STATIC_DEFECT"],
     r"\bselfdestruct\s*\(",
     "selfdestruct can destroy the vault and send its balance away."),
    ("SOL-005", "block.timestamp used as a random or guard source",
     "weak-randomness", "P3", ["S6_STATIC_DEFECT"],
     r"\bblock\.timestamp\b",
     "block.timestamp is miner-influenced; it is not a source of randomness."),
    ("SOL-006", "Transfer without checking the returned boolean",
     "unchecked-call", "P3", ["S6_STATIC_DEFECT"],
     r"\b\w+\.transfer\s*\(",
     "ERC20 transfer may return false without reverting."),
    ("SOL-007", "Function appears to lack an access-control modifier",
     "missing-auth", "P2", ["S3_CONTROLLER", "S6_STATIC_DEFECT"],
     r"function\s+(?!view|pure|constructor|receive|fallback)[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*(external|public)[^;{]*\{",
     "Confirm the function is intended to be reachable by anyone."),
    ("SOL-008", "Low-level call forwards all remaining gas",
     "reentrancy", "P2", ["S2_VALUE_SINK", "S5_PERMISSIONLESS_ENTRY", "S6_STATIC_DEFECT"],
     r"\.call\s*\{\s*value\s*:",
     "A value-bearing call forwards gas and can re-enter."),
    ("SOL-009", "Assembly block in a vault",
     "assembly", "P3", ["S6_STATIC_DEFECT"],
     r"\bassembly\s*\{",
     "Inline assembly bypasses the compiler's checks."),
    ("SOL-010", "Unchecked ERC20 return value on approve",
     "unchecked-call", "P3", ["S6_STATIC_DEFECT"],
     r"\.approve\s*\([^)]*\)\s*;",
     "Some tokens return false from approve instead of reverting."),
]

_RUST_RULES = [
    ("RS-001", "Unwrapping a Result or Option",
     "panic", "P3", ["S6_STATIC_DEFECT"],
     r"\.unwrap\s*\(\s*\)",
     "unwrap panics and aborts the call; a vault must not abort on input."),
    ("RS-002", "expect with a message",
     "panic", "P3", ["S6_STATIC_DEFECT"],
     r"\.expect\s*\(",
     "expect panics; a vault must return an error instead."),
    ("RS-003", "Unchecked arithmetic on vault accounting",
     "overflow", "P2", ["S2_VALUE_SINK", "S6_STATIC_DEFECT"],
     r"(shares|assets|amount|total_supply|balance)\s*[+\-*]=|[+\-*]=\s*(shares|assets|amount)",
     "Arithmetic on share balances can overflow without a checked build."),
    ("RS-004", "Block timestamp used as a guard",
     "weak-randomness", "P3", ["S6_STATIC_DEFECT"],
     r"\bblock\.timestamp\b|\bUNIX_TIMESTAMP\b",
     "Timestamps are miner-influenced."),
    ("RS-005", "Unsafe block in the accounting path",
     "unsafe", "P2", ["S6_STATIC_DEFECT"],
     r"\bunsafe\s*\{",
     "unsafe code bypasses the borrow checker's guarantees."),
    ("RS-006", "Panic or abort reachable from a public entry point",
     "panic", "P2", ["S5_PERMISSIONLESS_ENTRY", "S6_STATIC_DEFECT"],
     r"\bpanic!\s*\(|\bunreachable!\s*\(|\bprocess::abort\s*\(",
     "A public entry point that can abort is a denial of service."),
]

_COMPILED_SOL = [(rid, title, cat, sev, sig, re.compile(pat, re.IGNORECASE), advice)
                 for rid, title, cat, sev, sig, pat, advice in _SOLIDITY_RULES]
_COMPILED_RS = [(rid, title, cat, sev, sig, re.compile(pat), advice)
                for rid, title, cat, sev, sig, pat, advice in _RUST_RULES]

# A rule may name context that excuses the match.  Look-behind in a regex
# cannot do this: the width of "require(...)" is not fixed.
_EXCUSED_BY = {
    "SOL-006": ("require",),
    "SOL-010": ("require",),
}

_COMMENTS = re.compile(r"//.*?$|/\*.*?\*/", re.DOTALL | re.MULTILINE)


def strip_comments(text: str) -> str:
    return _COMMENTS.sub(" ", text)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def scan_text(text: str, language: str, filename: str = "<text>") -> List[Dict[str, Any]]:
    """Run every rule for one language over one source text."""
    rules = _COMPILED_SOL if language == "solidity" else _COMPILED_RS
    body = strip_comments(text)
    findings: List[Dict[str, Any]] = []
    for rule_id, title, category, severity, signals, pattern, advice in rules:
        excuses = _EXCUSED_BY.get(rule_id, ())
        for match in pattern.finditer(body):
            if excuses:
                context = body[max(0, match.start() - 120):match.start()].lower()
                if any(word in context for word in excuses):
                    continue
            findings.append({
                "rule_id": rule_id,
                "title": title,
                "category": category,
                "severity": severity,
                "signals": list(signals),
                "channel": "static",
                "file": filename,
                "line": _line_of(body, match.start()),
                "excerpt": match.group(0).strip()[:200],
                "advice": advice,
                "evidence": {
                    "rule_id": rule_id,
                    "file": filename,
                    "line": _line_of(body, match.start()),
                    "excerpt": match.group(0).strip()[:200],
                    "advice": advice,
                },
            })
    return findings


def scan_file(path: str) -> List[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return []
    ext = os.path.splitext(path)[1].lower()
    if ext in SOLIDITY_EXT:
        language = "solidity"
    elif ext in RUST_EXT:
        language = "rust"
    else:
        return []
    findings = scan_text(text, language, os.path.basename(path))
    for finding in findings:
        # The path is kept so the witness can re-read the very bytes
        # this finding was drawn from, rather than a summary of them.
        finding["file_path"] = os.path.abspath(path)
        finding["evidence"]["file_path"] = finding["file_path"]
    return findings


def iter_sources(root: str, limit: int = 400) -> List[str]:
    """Collect source files under a root, skipping vendored trees."""
    skip = {".git", "node_modules", "target", "out", "cache", "lib", "vendor",
            "__pycache__", ".venv", "venv", "build", "dist"}
    found: List[str] = []
    if not root or not os.path.isdir(root):
        return found
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in (SOLIDITY_EXT | RUST_EXT):
                found.append(os.path.join(base, name))
                if len(found) >= limit:
                    return found
    return found


def scan_tree(root: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path in iter_sources(root):
        findings.extend(scan_file(path))
    return findings