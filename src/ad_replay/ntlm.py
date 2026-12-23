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
import struct
from dataclasses import dataclass

from ad_replay.md4 import md4

SIGNATURE = b"NTLMSSP\x00"
NEGOTIATE = 1
CHALLENGE = 2
AUTHENTICATE = 3

# A reasonable default NegotiateFlags for our lab CHALLENGE: Unicode, NTLMv2
# target info, request target. The exact bits do not affect our calculations;
# they are advisory in this simplified exchange.
CHALLENGE_FLAGS_DEFAULT = 0xE28A8233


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


# --- NTLM message encoding / parsing -------------------------------------
#
# Each variable-length field is described by an 8-byte "security buffer":
# len (2), maxlen (2), offset (4) — all little-endian. The field's bytes live
# at `offset` in the message, outside the fixed header. See MS-NLMP 2.2.


@dataclass
class Challenge:
    server_challenge: bytes
    target_info: bytes
    flags: int


@dataclass
class Authenticate:
    user: str
    domain: str
    workstation: str
    nt_challenge_response: bytes


def _check_signature(data: bytes, expected_type: int) -> None:
    if len(data) < 12:
        raise ValueError("message too short for NTLM header")
    if data[:8] != SIGNATURE:
        raise ValueError("bad NTLM signature")
    (msg_type,) = struct.unpack_from("<I", data, 8)
    if msg_type != expected_type:
        raise ValueError(f"expected message type {expected_type}, got {msg_type}")


def _read_buffer(data: bytes, pos: int) -> bytes:
    """Read a security-buffer field descriptor at `pos` and return its bytes."""
    if pos + 8 > len(data):
        raise ValueError("security buffer descriptor out of range")
    length, _maxlen, offset = struct.unpack_from("<HHI", data, pos)
    if offset + length > len(data):
        raise ValueError("security buffer payload out of range")
    return data[offset : offset + length]


def _security_buffer(length: int, offset: int) -> bytes:
    return struct.pack("<HHI", length, length, offset)


def encode_negotiate(domain: str = "", workstation: str = "") -> bytes:
    """Encode a minimal NEGOTIATE message (type 1).

    Our server does not need the fields of this message, so we keep it minimal:
    signature, type, and a flags dword. Domain/workstation are accepted for API
    symmetry but not encoded.
    """
    flags = 0
    return SIGNATURE + struct.pack("<II", NEGOTIATE, flags)


def encode_challenge(server_challenge: bytes, target_info: bytes, flags: int) -> bytes:
    if len(server_challenge) != 8:
        raise ValueError("server_challenge must be 8 bytes")
    # Header: signature(8) type(4) TargetName buffer(8) flags(4)
    #         ServerChallenge(8) Reserved(8) TargetInfo buffer(8) = 48 bytes.
    header_len = 48
    target_name = b""  # we don't populate TargetName
    tn_off = header_len
    ti_off = tn_off + len(target_name)
    out = bytearray()
    out += SIGNATURE
    out += struct.pack("<I", CHALLENGE)
    out += _security_buffer(len(target_name), tn_off)
    out += struct.pack("<I", flags)
    out += server_challenge
    out += b"\x00" * 8  # Reserved
    out += _security_buffer(len(target_info), ti_off)
    out += target_name
    out += target_info
    return bytes(out)


def parse_challenge(data: bytes) -> Challenge:
    _check_signature(data, CHALLENGE)
    if len(data) < 48:
        raise ValueError("CHALLENGE message too short")
    (flags,) = struct.unpack_from("<I", data, 20)
    server_challenge = data[24:32]
    target_info = _read_buffer(data, 40)
    return Challenge(server_challenge=server_challenge, target_info=target_info, flags=flags)


def encode_authenticate(
    user: str,
    domain: str,
    workstation: str,
    nt_challenge_response: bytes,
    flags: int,
) -> bytes:
    """Encode an AUTHENTICATE message (type 3).

    Field order on the wire (MS-NLMP 2.2.1.3): LmChallengeResponse,
    NtChallengeResponse, DomainName, UserName, Workstation,
    EncryptedRandomSessionKey. We leave Lm and the session key empty.
    """
    domain_b = domain.encode("utf-16le")
    user_b = user.encode("utf-16le")
    ws_b = workstation.encode("utf-16le")
    lm = b""
    session_key = b""

    header_len = 64  # signature(8)+type(4)+6 buffers(48)+flags(4) = 64
    payload = bytearray()

    def add(chunk: bytes) -> tuple[int, int]:
        offset = header_len + len(payload)
        payload.extend(chunk)
        return len(chunk), offset

    lm_len, lm_off = add(lm)
    nt_len, nt_off = add(nt_challenge_response)
    dom_len, dom_off = add(domain_b)
    user_len, user_off = add(user_b)
    ws_len, ws_off = add(ws_b)
    key_len, key_off = add(session_key)

    out = bytearray()
    out += SIGNATURE
    out += struct.pack("<I", AUTHENTICATE)
    out += _security_buffer(lm_len, lm_off)
    out += _security_buffer(nt_len, nt_off)
    out += _security_buffer(dom_len, dom_off)
    out += _security_buffer(user_len, user_off)
    out += _security_buffer(ws_len, ws_off)
    out += _security_buffer(key_len, key_off)
    out += struct.pack("<I", flags)
    out += payload
    return bytes(out)


def parse_authenticate(data: bytes) -> Authenticate:
    _check_signature(data, AUTHENTICATE)
    if len(data) < 64:
        raise ValueError("AUTHENTICATE message too short")
    nt_challenge_response = _read_buffer(data, 20)
    domain = _read_buffer(data, 28).decode("utf-16le")
    user = _read_buffer(data, 36).decode("utf-16le")
    workstation = _read_buffer(data, 44).decode("utf-16le")
    return Authenticate(
        user=user,
        domain=domain,
        workstation=workstation,
        nt_challenge_response=nt_challenge_response,
    )


# AV-pair IDs (MS-NLMP 2.2.2.1)
_AV_EOL = 0x0000
_AV_NB_COMPUTER_NAME = 0x0001
_AV_NB_DOMAIN_NAME = 0x0002
_AV_DNS_COMPUTER_NAME = 0x0003
_AV_DNS_DOMAIN_NAME = 0x0004


def _av_pair(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def build_target_info(domain: str, server: str) -> bytes:
    """Build a target-info AV-pair list for the lab domain.

    Includes NetBIOS and DNS names plus EOL. The content is echoed back by the
    client inside ``temp``; its exact value does not affect our own calculation,
    but a real client (e.g. Impacket) expects the DNS-name pairs to be present,
    so we include them for interoperability.
    """
    return (
        _av_pair(_AV_NB_DOMAIN_NAME, domain.encode("utf-16le"))
        + _av_pair(_AV_NB_COMPUTER_NAME, server.encode("utf-16le"))
        + _av_pair(_AV_DNS_DOMAIN_NAME, domain.encode("utf-16le"))
        + _av_pair(_AV_DNS_COMPUTER_NAME, server.encode("utf-16le"))
        + _av_pair(_AV_EOL, b"")
    )

AUTH_FLAGS_DEFAULT = 0xE2888235
