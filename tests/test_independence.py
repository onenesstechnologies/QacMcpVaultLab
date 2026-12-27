"""The witness must be independent of the engine it checks.

This is the test that makes DOUBLE-CONFIRMED mean something.  If the
witness package could import the audit package, agreement between them
would be a tautology rather than evidence.
"""

from __future__ import annotations

import ast
import os
import pathlib

WATCH = pathlib.Path(__file__).resolve().parent.parent / "qacvl" / "witness"
AUDIT = pathlib.Path(__file__).resolve().parent.parent / "qacvl" / "audit"


def _imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:                     # relative import
                names.append("." * node.level + module)
            else:
                names.append(module)
    return names


def test_witness_never_imports_the_audit_engine():
    for path in sorted(WATCH.glob("*.py")):
        for name in _imports(path):
            assert "audit" not in name, \
                "%s imports %r, which breaks independence" % (path.name, name)


def test_audit_engine_does_not_import_the_witness_at_all():
    """The two halves share nothing."""
    offenders = []
    for path in sorted(AUDIT.glob("*.py")):
        for name in _imports(path):
            if "witness" in name:
                offenders.append("%s imports %r" % (path.name, name))
    assert not offenders, offenders


def test_the_two_halves_are_physically_separate():
    assert WATCH.is_dir() and AUDIT.is_dir()
    assert WATCH.resolve() != AUDIT.resolve()


def test_the_witness_selector_table_is_computed_not_copied():
    """The witness computes its own selectors from its own Keccak.

    A copied table would make the corroboration a tautology: the
    witness would be agreeing with the audit engine's arithmetic.
    """
    from qacvl.witness import vaultscan
    from qacvl.witness.keccak import keccak256_hex

    for name, selector in vaultscan.selectors().items():
        # keccak256_hex already carries the 0x prefix, so the selector is
        # its first ten characters: 0x and four bytes.
        real = keccak256_hex(name.encode())[:10]
        assert selector == real, "%s: table has %s, real is %s" % (
            name, selector, real)


def test_the_witness_matcher_is_not_the_audit_matcher():
    """The two halves must read a dispatch table in different ways.

    The audit engine searches the bytecode for a selector as a
    substring.  The witness walks the opcodes.  If the witness used the
    same search, a selector inside a data blob would satisfy both.
    """
    from qacvl.witness import vaultscan

    table = vaultscan.selectors()
    blob = table["deposit(uint256,address)"][2:]
    payload = "7f" + "00" * 12 + blob + "00" * 12
    result = vaultscan.scan("0x60" + payload)
    assert "deposit(uint256,address)" not in result["matched"]