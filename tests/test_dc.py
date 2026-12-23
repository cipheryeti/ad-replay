from ad_replay import dc, ntlm
from tests.fixtures import ms_nlmp as v


def _auth_for(user, domain, nt_hash):
    key = ntlm.ntowfv2(user, domain, nt_hash)
    temp = ntlm.build_temp(v.TIMESTAMP, v.CLIENT_CHALLENGE, v.TARGET_INFO)
    _, resp = ntlm.ntlmv2_response(key, v.SERVER_CHALLENGE, temp)
    return ntlm.parse_authenticate(
        ntlm.encode_authenticate(user, domain, v.WORKSTATION, resp, v.AUTH_FLAGS)
    )


def test_valid_login_accepted():
    d = dc.DC()
    d.add_user("User", "Domain", "Password")
    r = d.verify(_auth_for("User", "Domain", v.NT_HASH), v.SERVER_CHALLENGE)
    assert r.accepted


def test_wrong_hash_rejected():  # Review Focus #2
    d = dc.DC()
    d.add_user("User", "Domain", "Password")
    bad = ntlm.nt_hash("WrongPassword")
    r = d.verify(_auth_for("User", "Domain", bad), v.SERVER_CHALLENGE)
    assert not r.accepted


def test_unknown_user_rejected():  # Review Focus #3
    d = dc.DC()
    r = d.verify(_auth_for("Nobody", "Domain", v.NT_HASH), v.SERVER_CHALLENGE)
    assert not r.accepted
    assert "Nobody" not in r.reason  # does not leak the attempted username


def test_empty_user_rejected():  # Review Focus #1
    d = dc.DC()
    r = d.verify(_auth_for("", "", v.NT_HASH), v.SERVER_CHALLENGE)
    assert not r.accepted


def test_add_user_by_hash_enables_login():
    d = dc.DC()
    d.add_user_by_hash("User", "Domain", v.NT_HASH)
    r = d.verify(_auth_for("User", "Domain", v.NT_HASH), v.SERVER_CHALLENGE)
    assert r.accepted


def test_dc_does_not_store_plaintext_password():
    d = dc.DC()
    d.add_user("User", "Domain", "Password")
    assert "Password" not in repr(d.__dict__)
