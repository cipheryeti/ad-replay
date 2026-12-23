"""Minimal keyed container for the lab Kerberos: RC4 plus an HMAC-MD5 tag.

A principal's key is its NT hash (the same hash as in the NTLM part), echoing
Kerberos RC4-HMAC (etype 23). ``seal`` gives a blob only the key holder can open
and verify; ``unseal`` checks integrity in constant time.

This is a deliberately simplified, lab-only construction: it reuses the RC4
keystream across messages sharing a key, which a real cipher must never do. It
is here to make the idea "a ticket is encrypted with a principal's key"
concrete, not to be a secure or wire-compatible Kerberos.
"""

from __future__ import annotations

import hmac


def rc4(key: bytes, data: bytes) -> bytes:
    """RC4 stream cipher (symmetric: applying it twice with the same key undoes it)."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def seal(key: bytes, data: bytes) -> bytes:
    """Encrypt and authenticate ``data`` under ``key``: ``HMAC_MD5(key,data) + RC4(key,data)``."""
    tag = hmac.new(key, data, "md5").digest()
    return tag + rc4(key, data)


def unseal(key: bytes, blob: bytes) -> bytes:
    """Decrypt and verify a sealed blob. Raise ValueError if the key is wrong or it was tampered."""
    if len(blob) < 16:
        raise ValueError("sealed blob too short")
    tag, cipher = blob[:16], blob[16:]
    data = rc4(key, cipher)
    if not hmac.compare_digest(hmac.new(key, data, "md5").digest(), tag):
        raise ValueError("bad key or tampered ciphertext")
    return data
