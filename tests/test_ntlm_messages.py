import pytest

from ad_replay import ntlm
from tests.fixtures import ms_nlmp as v


def test_encode_negotiate_has_signature_and_type():
    data = ntlm.encode_negotiate()
    assert data[:8] == b"NTLMSSP\x00"
    assert data[8:12] == (1).to_bytes(4, "little")


def test_parse_challenge_from_ms_nlmp():
    ch = ntlm.parse_challenge(v.CHALLENGE_MESSAGE)
    assert ch.server_challenge == v.SERVER_CHALLENGE
    assert ch.target_info == v.TARGET_INFO
    assert ch.flags == v.CHALLENGE_FLAGS


def test_encode_challenge_roundtrips():
    data = ntlm.encode_challenge(v.SERVER_CHALLENGE, v.TARGET_INFO, v.CHALLENGE_FLAGS)
    ch = ntlm.parse_challenge(data)
    assert ch.server_challenge == v.SERVER_CHALLENGE
    assert ch.target_info == v.TARGET_INFO


def test_parse_authenticate_from_ms_nlmp():
    a = ntlm.parse_authenticate(v.AUTHENTICATE_MESSAGE)
    assert a.user == v.USER
    assert a.domain == v.DOMAIN
    assert a.workstation == v.WORKSTATION
    assert a.nt_challenge_response == v.NT_CHALLENGE_RESPONSE


def test_encode_authenticate_roundtrips():
    data = ntlm.encode_authenticate(
        user=v.USER,
        domain=v.DOMAIN,
        workstation=v.WORKSTATION,
        nt_challenge_response=v.NT_CHALLENGE_RESPONSE,
        flags=v.AUTH_FLAGS,
    )
    back = ntlm.parse_authenticate(data)
    assert back.user == v.USER
    assert back.domain == v.DOMAIN
    assert back.workstation == v.WORKSTATION
    assert back.nt_challenge_response == v.NT_CHALLENGE_RESPONSE


def test_parse_authenticate_non_ascii_user_roundtrips():  # Review Focus #5
    data = ntlm.encode_authenticate(
        user="Üser",
        domain="Domain",
        workstation="COMPUTER",
        nt_challenge_response=v.NT_CHALLENGE_RESPONSE,
        flags=v.AUTH_FLAGS,
    )
    assert ntlm.parse_authenticate(data).user == "Üser"


def test_parse_rejects_truncated_message():  # Review Focus #4
    with pytest.raises(ValueError):
        ntlm.parse_authenticate(v.AUTHENTICATE_MESSAGE[:20])


def test_parse_rejects_bad_signature():
    with pytest.raises(ValueError):
        ntlm.parse_challenge(b"BADSIG\x00\x00" + v.CHALLENGE_MESSAGE[8:])


def test_parse_rejects_offset_out_of_range():  # Review Focus #4
    # a security-buffer offset pointing past the end of the buffer
    bad = bytearray(v.AUTHENTICATE_MESSAGE)
    # NtChallengeResponse offset field is at 0x14+4 = 0x18
    bad[0x18:0x1C] = (9999).to_bytes(4, "little")
    with pytest.raises(ValueError):
        ntlm.parse_authenticate(bytes(bad))
