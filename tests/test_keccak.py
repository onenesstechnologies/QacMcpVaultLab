"""Keccak-256 against the published Ethereum vectors.

The reference values are the ones the community uses for
keccak256("") and keccak256("abc").  If this fails, every address the
laboratory derives is wrong.
"""

from __future__ import annotations

from qacvl.witness.keccak import keccak256, keccak256_hex


def test_empty_string():
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


def test_abc():
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")


def test_hex_prefix():
    assert keccak256_hex(b"abc").startswith("0x")


def test_length_is_always_32_bytes():
    for payload in (b"", b"a", b"x" * 136, b"y" * 200):
        assert len(keccak256(payload)) == 32


def test_the_length_boundary_is_absorbed_correctly():
    """One byte over the rate must not collide with the rate itself."""
    assert keccak256(b"a" * 135) != keccak256(b"a" * 136)


def test_distinct_inputs_give_distinct_digests():
    assert keccak256(b"vault-1") != keccak256(b"vault-2")