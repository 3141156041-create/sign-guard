# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Pure-Python Ed25519 signatures (RFC 8032), zero dependencies.

Implemented from the RFC 8032 algorithm description so the tool works
offline on any machine with no crypto library installed.  It signs
short payloads (file hashes / certificates), so pure-Python speed is
plenty.  Verified against the RFC 8032 test vectors in the test suite.
"""
import hashlib

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p, e):
    if e == 0:
        return 0, 1
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encode_int(y):
    return y.to_bytes(32, "little")


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _decode_int(data):
    return int.from_bytes(data, "little")


def _decode_point(data):
    if len(data) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _Q:
        raise ValueError("bad point")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    # On-curve check: -x^2 + y^2 = 1 + d x^2 y^2 (mod q)
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point not on curve")
    return x, y


def _hint(data):
    return int.from_bytes(_sha512(data), "little")


def _clamp(h):
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a


def public_key(seed):
    """32-byte seed -> 32-byte public key."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    a = _clamp(_sha512(seed))
    return _encode_point(_scalarmult(_B, a))


def sign(seed, message):
    """Sign message (bytes) with 32-byte seed -> 64-byte signature."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + message) % _L
    r_point = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(r_point + pub + message) * a) % _L
    return r_point + _encode_int(s)


def verify(public, message, signature):
    """True iff signature is valid for message under public key."""
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public)
        s = _decode_int(signature[32:])
        if s >= _L:
            return False
        h = _hint(signature[:32] + public + message) % _L
        # [S]B == R + [H(R,A,M)]A
        return _scalarmult(_B, s) == _edwards(r_point,
                                              _scalarmult(a_point, h))
    except Exception:
        return False
