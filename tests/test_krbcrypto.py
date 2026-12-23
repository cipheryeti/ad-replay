import pytest

from ad_replay import krbcrypto


def test_rc4_known_answer():
    # RFC 6229 / classic test vector: key "Key", plaintext "Plaintext"
    ct = krbcrypto.rc4(b"Key", b"Plaintext")
    assert ct.hex() == "bbf316e8d940af0ad3"


def test_rc4_is_involutive():
    key = b"secret-key"
    data = b"hello kerberos"
    assert krbcrypto.rc4(key, krbcrypto.rc4(key, data)) == data


def test_seal_unseal_roundtrip():
    key = bytes(range(16))
    data = b'{"user":"alice"}'
    blob = krbcrypto.seal(key, data)
    assert blob != data
    assert krbcrypto.unseal(key, blob) == data


def test_unseal_with_wrong_key_raises():
    blob = krbcrypto.seal(b"\x01" * 16, b"secret ticket")
    with pytest.raises(ValueError):
        krbcrypto.unseal(b"\x02" * 16, blob)


def test_unseal_rejects_tampered_blob():
    blob = bytearray(krbcrypto.seal(b"k" * 16, b"payload"))
    blob[-1] ^= 0xFF
    with pytest.raises(ValueError):
        krbcrypto.unseal(b"k" * 16, bytes(blob))
