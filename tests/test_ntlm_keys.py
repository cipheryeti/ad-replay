from ad_replay import ntlm
from tests.fixtures import ms_nlmp as v


def test_nt_hash_matches_ms_nlmp():
    assert ntlm.nt_hash(v.PASSWORD) == v.NT_HASH


def test_ntowfv2_matches_ms_nlmp():
    assert ntlm.ntowfv2(v.USER, v.DOMAIN, v.NT_HASH) == v.NTOWFV2


def test_ntowfv2_uppercases_user_not_domain():
    # user is upper-cased, so different user case yields the same key
    a = ntlm.ntowfv2("user", "Domain", v.NT_HASH)
    b = ntlm.ntowfv2("USER", "Domain", v.NT_HASH)
    assert a == b


def test_ntowfv2_domain_case_matters():
    # domain is NOT upper-cased, so its case changes the key
    a = ntlm.ntowfv2("User", "domain", v.NT_HASH)
    b = ntlm.ntowfv2("User", "Domain", v.NT_HASH)
    assert a != b


def test_ntowfv2_non_ascii_user():  # Review Focus #5
    out = ntlm.ntowfv2("Üser", "Domain", v.NT_HASH)
    assert len(out) == 16
