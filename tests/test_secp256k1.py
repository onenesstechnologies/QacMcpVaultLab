"""secp256k1 round trips, and the rejection of a tampered signature."""

from __future__ import annotations

import pytest

from qacvl.witness.secp256k1 import (N, bytes_to_public, is_on_curve,
                                    point_mul, private_to_public,
                                    public_to_bytes, recover_public, sign,
                                    verify)

PRIVATE = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF


def test_the_generator_is_on_the_curve():
    from qacvl.witness.secp256k1 import generator
    assert is_on_curve(generator())


def test_scalar_multiplication_stays_on_the_curve():
    for k in (1, 2, 3, 12345, N - 1):
        point = point_mul(k, (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
                              0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8))
        assert is_on_curve(point)


def test_sign_and_verify():
    message = bytes.fromhex("11" * 32)
    r, s, recovery_id = sign(message, PRIVATE)
    public = private_to_public(PRIVATE)
    assert verify(message, r, s, public)
    assert 0 <= recovery_id < 4


def test_a_tampered_message_fails_verification():
    message = bytes.fromhex("11" * 32)
    r, s, _ = sign(message, PRIVATE)
    public = private_to_public(PRIVATE)
    assert not verify(bytes.fromhex("22" * 32), r, s, public)


def test_recovery_returns_the_signing_key():
    message = bytes.fromhex("33" * 32)
    r, s, recovery_id = sign(message, PRIVATE)
    recovered = recover_public(message, r, s, recovery_id)
    assert recovered == private_to_public(PRIVATE)


def test_public_key_encoding_round_trips():
    public = private_to_public(PRIVATE)
    for encoded in (public_to_bytes(public, compressed=True),
                    public_to_bytes(public, compressed=False)):
        assert bytes_to_public(encoded) == public


def test_signing_is_deterministic():
    message = bytes.fromhex("44" * 32)
    assert sign(message, PRIVATE) == sign(message, PRIVATE)


def test_an_out_of_range_private_key_is_refused():
    with pytest.raises(ValueError):
        private_to_public(0)
    with pytest.raises(ValueError):
        private_to_public(N)