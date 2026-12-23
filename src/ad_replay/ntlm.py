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


def build_temp(timestamp: bytes, client_challenge: bytes, target_info: bytes) -> bytes:
    """Build the NTLMv2 ``temp`` blob (MS-NLMP 2.2.2.7 NTLMv2_CLIENT_CHALLENGE).

    Layout: ``0x01 0x01`` + 6 reserved zero bytes + 8-byte ``timestamp`` +
    8-byte ``client_challenge`` + 4 reserved zero bytes + ``target_info`` (AV
    pairs ending in MsvAvEOL) + 4 trailing zero bytes.

    ``timestamp`` and ``client_challenge`` are passed in, never read from the
    clock or an RNG inside here. That keeps the calculation deterministic, which
    is what both the fixed MS-NLMP vectors and the later seeded replay rely on.
    This determinism is for the lab only; real clients use a live clock and a
    random client challenge.
    """
    if len(timestamp) != 8:
        raise ValueError("timestamp must be 8 bytes")
    if len(client_challenge) != 8:
        raise ValueError("client_challenge must be 8 bytes")
    return (
        b"\x01\x01"
        + b"\x00" * 6
        + timestamp
        + client_challenge
        + b"\x00" * 4
        + target_info
        + b"\x00" * 4
    )


def ntlmv2_response(
    response_key_nt: bytes, server_challenge: bytes, temp: bytes
) -> tuple[bytes, bytes]:
    """Compute ``(nt_proof_str, nt_challenge_response)`` (MS-NLMP 3.3.2).

    ``nt_proof_str = HMAC_MD5(response_key_nt, server_challenge + temp)`` and
    ``nt_challenge_response = nt_proof_str + temp``.

    The proof is bound to ``server_challenge``, which the server picks fresh each
    time, so replaying an old response does not work.
    """
    nt_proof_str = _hmac_md5(response_key_nt, server_challenge + temp)
    return nt_proof_str, nt_proof_str + temp
