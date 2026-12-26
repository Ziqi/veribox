# SPDX-License-Identifier: Apache-2.0
"""Ed25519 (RFC 8032) pluggable backend with zero-dependency pure-Python implementation."""

from __future__ import annotations

import hashlib
from typing import Optional, Protocol, Tuple

# Curve25519 / Edwards25519 constants (RFC 8032 Section 5.1)
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod P

_Point = Tuple[int, int, int, int]  # Extended coordinates (X, Y, Z, T)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    check = (v * x * x) % _P
    if check != u:
        if check == (-u) % _P:
            x = (x * _I) % _P
        else:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(p1: _Point, p2: _Point) -> _Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p1: _Point) -> _Point:
    x1, y1, z1, _ = p1
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1))) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


_NEUTRAL: _Point = (0, 1, 1, 0)
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE: _Point = (_BX, _BY, 1, (_BX * _BY) % _P)

# All 8 canonical Edwards25519 torsion points (orders 1, 2, 4, 8 where [8]P == Neutral)
# plus non-canonical x=0, sign=1 encodings.
_SMALL_ORDER_POINTS = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)


def is_small_order_or_non_canonical_point(data: bytes) -> bool:
    """Return True if 32-byte point encoding is non-canonical (y >= p) or has order dividing 8."""
    if len(data) != 32:
        return True
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _P:
        return True
    return data in _SMALL_ORDER_POINTS


def _scalar_mult(s: int, pt: _Point) -> _Point:
    res = _NEUTRAL
    addend = pt
    while s > 0:
        if s & 1:
            res = _point_add(res, addend)
        addend = _point_double(addend)
        s >>= 1
    return res


def _point_encode(pt: _Point) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    x_aff = (x * z_inv) % _P
    y_aff = (y * z_inv) % _P
    enc = y_aff | ((x_aff & 1) << 255)
    return enc.to_bytes(32, "little")


def _point_decode(data: bytes) -> Optional[_Point]:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: _Point, p2: _Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _expand_seed(seed: bytes) -> Tuple[int, bytes]:
    h = bytearray(_sha512(seed))
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    scalar = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    return scalar, prefix


class Ed25519Backend(Protocol):
    name: str

    def derive_public_key(self, seed: bytes) -> bytes: ...

    def sign(self, seed: bytes, message: bytes) -> bytes: ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


class PurePythonEd25519:
    """RFC 8032 PureEdDSA using Python integer arithmetic only."""

    name = "pure-python"

    def derive_public_key(self, seed: bytes) -> bytes:
        if len(seed) != 32:
            raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
        a, _ = _expand_seed(seed)
        return _point_encode(_scalar_mult(a, _BASE))

    def sign(self, seed: bytes, message: bytes) -> bytes:
        if len(seed) != 32:
            raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
        a, prefix = _expand_seed(seed)
        pub = _point_encode(_scalar_mult(a, _BASE))
        r = int.from_bytes(_sha512(prefix + message), "little") % _L
        r_enc = _point_encode(_scalar_mult(r, _BASE))
        k = int.from_bytes(_sha512(r_enc + pub + message), "little") % _L
        s = (r + k * a) % _L
        return r_enc + s.to_bytes(32, "little")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        if is_small_order_or_non_canonical_point(public_key) or is_small_order_or_non_canonical_point(signature[:32]):
            return False
        s_int = int.from_bytes(signature[32:], "little")
        if s_int >= _L:
            return False
        a_pt = _point_decode(public_key)
        r_pt = _point_decode(signature[:32])
        if a_pt is None or r_pt is None:
            return False
        k = int.from_bytes(_sha512(signature[:32] + public_key + message), "little") % _L
        lhs = _scalar_mult(s_int, _BASE)
        rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
        return _point_equal(lhs, rhs)


class CryptographyEd25519:
    """Optional OpenSSL-backed Ed25519 backend via `cryptography`."""

    name = "cryptography"

    def __init__(self) -> None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self._InvalidSignature = InvalidSignature
        self._Priv = Ed25519PrivateKey
        self._Pub = Ed25519PublicKey
        self._Encoding = Encoding
        self._PublicFormat = PublicFormat

    def derive_public_key(self, seed: bytes) -> bytes:
        priv = self._Priv.from_private_bytes(seed)
        return priv.public_key().public_bytes(self._Encoding.Raw, self._PublicFormat.Raw)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        priv = self._Priv.from_private_bytes(seed)
        return priv.sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        if is_small_order_or_non_canonical_point(public_key) or is_small_order_or_non_canonical_point(signature[:32]):
            return False
        if int.from_bytes(signature[32:], "little") >= _L:
            return False
        try:
            pub = self._Pub.from_public_bytes(public_key)
            pub.verify(signature, message)
            return True
        except (ValueError, self._InvalidSignature):
            return False


_PURE_BACKEND = PurePythonEd25519()
_DEFAULT_BACKEND: Optional[Ed25519Backend] = None


def get_default_backend(*, prefer_pure: bool = False) -> Ed25519Backend:
    global _DEFAULT_BACKEND
    if prefer_pure:
        return _PURE_BACKEND
    if _DEFAULT_BACKEND is None:
        try:
            _DEFAULT_BACKEND = CryptographyEd25519()
        except ImportError:
            _DEFAULT_BACKEND = _PURE_BACKEND
    return _DEFAULT_BACKEND
