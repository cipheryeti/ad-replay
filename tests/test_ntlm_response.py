from ad_replay import ntlm
from tests.fixtures import ms_nlmp as v


def test_temp_matches_ms_nlmp():
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    assert temp == v.TEMP


def test_ntproofstr_matches_ms_nlmp():
    key = ntlm.ntowfv2(v.USER, v.DOMAIN, v.NT_HASH)
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    proof, _ = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    assert proof == v.NT_PROOF_STR


def test_nt_challenge_response_matches_ms_nlmp():
    key = ntlm.ntowfv2(v.USER, v.DOMAIN, v.NT_HASH)
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    _, resp = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    assert resp == v.NT_CHALLENGE_RESPONSE


def test_response_is_deterministic_for_same_inputs():
    key = ntlm.ntowfv2(v.USER, v.DOMAIN, v.NT_HASH)
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    r1 = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    r2 = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    assert r1 == r2


def test_response_changes_with_server_challenge():
    # a fresh server challenge changes the response: this is why replay fails
    key = ntlm.ntowfv2(v.USER, v.DOMAIN, v.NT_HASH)
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    proof_a, _ = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    proof_b, _ = ntlm.ntlmv2_response(key, b"\xff" * 8, temp)
    assert proof_a != proof_b
