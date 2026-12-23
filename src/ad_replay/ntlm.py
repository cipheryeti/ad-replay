"""Pure NTLMv2 calculations and message encoding/parsing.

This module knows nothing about sockets or HTTP — it only turns bytes into
bytes. That isolation is what lets us validate it directly against the Microsoft
[MS-NLMP] 4.2.4 sample vectors.

All strings are encoded UTF-16LE and all integers are little-endian, matching
the wire format. Everything here is for a local educational lab with fictional
accounts only.
"""

from __future__ import annotations

import hmac

from ad_replay.md4 import md4


def _hmac_md5(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, "md5").digest()


def nt_hash(password: str) -> bytes:
    """NT hash of a password: ``MD4(password)`` with the password UTF-16LE.

    The password is only ever needed here. Everything downstream uses the
    16-byte NT hash — which is exactly why Pass-the-Hash works.
    """
    return md4(password.encode("utf-16le"))


def ntowfv2(user: str, domain: str, nt_hash_value: bytes) -> bytes:
    """NTOWFv2 key: ``HMAC_MD5(nt_hash, UPPER(user) + domain)`` (UTF-16LE).

    Note: only ``user`` is upper-cased; ``domain`` is used as-is (MS-NLMP).
    """
    identity = user.upper().encode("utf-16le") + domain.encode("utf-16le")
    return _hmac_md5(nt_hash_value, identity)
