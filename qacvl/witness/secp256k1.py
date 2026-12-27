"""secp256k1 signing and verification, from the standard library only.

The witness needs to check that a claim was signed by the key it claims
to come from, without asking the engine that produced the claim.  So the
curve arithmetic here is written out rather than imported.

Only what the laboratory needs is implemented: ECDSA over secp256k1 with
RFC 6979 deterministic nonces, low-s normalisation, and public key
recovery.  This is not audited production cryptography; it is an
independent second opinion.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = Optional[Tuple[int, int]]


def _inv(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, point: Point) -> Point:
    result: Point = None
    addend = point
    k %= N
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def generator() -> Point:
    return (GX, GY)


def is_on_curve(point: Point) -> bool:
    if point is None:
        return False
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _rfc6979_k(private_key: int, message_hash: bytes) -> int:
    """Deterministic nonce, so a signature is reproducible."""
    v = b"\x01" * 32
    k = b"\x00" * 32
    priv = private_key.to_bytes(32, "big")
    k = hmac.new(k, v + b"\x00" + priv + message_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + priv + message_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def private_to_public(private_key: int) -> Tuple[int, int]:
    if not 1 <= private_key < N:
        raise ValueError("private key out of range")
    point = point_mul(private_key, generator())
    if point is None:
        raise ValueError("private key maps to the point at infinity")
    return point


def public_to_bytes(point: Tuple[int, int], compressed: bool = True) -> bytes:
    x, y = point
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def bytes_to_public(data: bytes) -> Tuple[int, int]:
    if len(data) == 65 and data[0] == 0x04:
        x = int.from_bytes(data[1:33], "big")
        y = int.from_bytes(data[33:65], "big")
        return (x, y)
    if len(data) == 64:
        x = int.from_bytes(data[:32], "big")
        y = int.from_bytes(data[32:], "big")
        return (x, y)
    if len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:33], "big")
        alpha = (pow(x, 3, P) + A * x + B) % P
        y = pow(alpha, (P + 1) // 4, P)
        if y % 2 != data[0] % 2:
            y = P - y
        return (x, y)
    raise ValueError("unsupported public key encoding")


def sign(message_hash: bytes, private_key: int) -> Tuple[int, int, int]:
    """Return (r, s, recovery_id) over a 32-byte message hash."""
    z = int.from_bytes(message_hash, "big")
    while True:
        k = _rfc6979_k(private_key, message_hash)
        point = point_mul(k, generator())
        if point is None:
            continue
        r = point[0] % N
        if r == 0:
            continue
        k_inv = _inv(k, N)
        s = k_inv * (z + r * private_key) % N
        if s == 0:
            continue
        recovery_id = (point[1] & 1) | (2 if point[0] >= N else 0)
        if s > N // 2:
            s = N - s
            recovery_id ^= 1
        return r, s, recovery_id


def verify(message_hash: bytes, r: int, s: int, public_point: Tuple[int, int]) -> bool:
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(message_hash, "big")
    w = _inv(s, N)
    u1 = z * w % N
    u2 = r * w % N
    point = point_add(point_mul(u1, generator()), point_mul(u2, public_point))
    if point is None:
        return False
    return point[0] % N == r


def recover_public(message_hash: bytes, r: int, s: int, recovery_id: int) -> Point:
    z = int.from_bytes(message_hash, "big")
    x = r + N if (recovery_id & 2) else r
    if x >= P:
        return None
    alpha = (pow(x, 3, P) + A * x + B) % P
    y = pow(alpha, (P + 1) // 4, P)
    if (y & 1) != (recovery_id & 1):
        y = P - y
    if (y * y - (x * x * x + A * x + B)) % P != 0:
        return None
    point = (x, y)
    r_inv = _inv(r, N)
    u1 = (-z * r_inv) % N
    u2 = (s * r_inv) % N
    return point_add(point_mul(u1, generator()), point_mul(u2, point))


def sign_hex(message_hash: bytes, private_key: int) -> str:
    r, s, recovery_id = sign(message_hash, private_key)
    return "0x%064x%064x%02x" % (r, s, recovery_id)


def verify_hex(message_hash: bytes, signature_hex: str,
               public_point: Tuple[int, int]) -> bool:
    raw = signature_hex[2:] if signature_hex.startswith("0x") else signature_hex
    if len(raw) != 130:
        return False
    r = int(raw[0:64], 16)
    s = int(raw[64:128], 16)
    return verify(message_hash, r, s, public_point)