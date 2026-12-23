"""MD4 message digest, implemented from scratch (RFC 1320).

We implement MD4 ourselves because modern OpenSSL/``hashlib`` disable it, so we
cannot depend on the standard library for it. MD4 is cryptographically broken
and is used here only because the NT hash is defined as ``MD4(password)`` — this
is a faithful reimplementation of a legacy algorithm for a lab, never a
recommendation to use MD4 for anything real.
"""

from __future__ import annotations

import struct

_MASK = 0xFFFFFFFF


def _left_rotate(x: int, n: int) -> int:
    x &= _MASK
    return ((x << n) | (x >> (32 - n))) & _MASK


def _f(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z)


def _g(x: int, y: int, z: int) -> int:
    return (x & y) | (x & z) | (y & z)


def _h(x: int, y: int, z: int) -> int:
    return x ^ y ^ z


def md4(data: bytes) -> bytes:
    """Return the 16-byte MD4 digest of ``data`` (RFC 1320)."""
    msg = bytearray(data)
    orig_len_bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF

    # Padding: a single 0x80 byte, then zeros until length ≡ 56 (mod 64),
    # then the original length in bits as a 64-bit little-endian integer.
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for offset in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[offset : offset + 64]))
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for i in range(4):
            k = i * 4
            a = _left_rotate(a + _f(b, c, d) + x[k], 3)
            d = _left_rotate(d + _f(a, b, c) + x[k + 1], 7)
            c = _left_rotate(c + _f(d, a, b) + x[k + 2], 11)
            b = _left_rotate(b + _f(c, d, a) + x[k + 3], 19)

        # Round 2
        for i in range(4):
            a = _left_rotate(a + _g(b, c, d) + x[i] + 0x5A827999, 3)
            d = _left_rotate(d + _g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = _left_rotate(c + _g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = _left_rotate(b + _g(c, d, a) + x[i + 12] + 0x5A827999, 13)

        # Round 3
        for i in (0, 2, 1, 3):
            a = _left_rotate(a + _h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = _left_rotate(d + _h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = _left_rotate(c + _h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = _left_rotate(b + _h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & _MASK
        b = (b + bb) & _MASK
        c = (c + cc) & _MASK
        d = (d + dd) & _MASK

    return struct.pack("<4I", a, b, c, d)
