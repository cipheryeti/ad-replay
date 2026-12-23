import pytest

from ad_replay import clock, kerberos, krbcrypto, ntlm


def _build():
    cl = clock.Clock(start_seconds=0)
    kdc = kerberos.KDC(cl, krbtgt_password="krbtgtP@ss", ticket_lifetime=600)
    kdc.add_user("alice", "LAB", "AlicePw1")
    kdc.add_service("HTTP/app", "Svc0nePw")
    svc = kerberos.Service("HTTP/app", "Svc0nePw", cl)
    return cl, kdc, svc


def test_normal_flow_as_tgs_ap_succeeds():
    cl, kdc, svc = _build()
    tgt, session_key = kdc.as_req("alice", "LAB", "AlicePw1")
    st, svc_session = kdc.tgs_req("alice", tgt, session_key, "HTTP/app")
    assert svc.verify_ap_req("alice", st, svc_session).accepted


def test_as_req_rejects_wrong_password():
    cl, kdc, svc = _build()
    with pytest.raises(ValueError):
        kdc.as_req("alice", "LAB", "WrongPw")


def test_golden_ticket_accepted_before_rotation():
    cl, kdc, svc = _build()
    # Attacker holds the krbtgt key and forges a TGT for a made-up admin.
    forged = kdc.forge_tgt_for_test("evil-admin", "LAB", privileges=["domain-admin"])
    st, svc_session = kdc.tgs_req("evil-admin", forged.tgt, forged.session_key, "HTTP/app")
    assert svc.verify_ap_req("evil-admin", st, svc_session).accepted


def test_golden_ticket_rejected_after_krbtgt_rotation():
    cl, kdc, svc = _build()
    forged = kdc.forge_tgt_for_test("evil-admin", "LAB", privileges=["domain-admin"])
    kdc.rotate_krbtgt("newKrbtgtP@ss2")  # rotate so the old krbtgt key no longer opens the TGT
    with pytest.raises(ValueError):
        kdc.tgs_req("evil-admin", forged.tgt, forged.session_key, "HTTP/app")


def test_expired_tgt_rejected():
    cl, kdc, svc = _build()
    tgt, session_key = kdc.as_req("alice", "LAB", "AlicePw1")
    cl.advance(10_000)  # well past the 600s lifetime
    with pytest.raises(kerberos.TicketExpired):
        kdc.tgs_req("alice", tgt, session_key, "HTTP/app")


def test_service_ticket_is_sealed_with_service_key():
    # Kerberoasting premise: the service ticket opens with the service account key.
    cl, kdc, svc = _build()
    tgt, session_key = kdc.as_req("alice", "LAB", "AlicePw1")
    st, _ = kdc.tgs_req("alice", tgt, session_key, "HTTP/app")
    svc_key = ntlm.nt_hash("Svc0nePw")
    opened = krbcrypto.unseal(svc_key, st)  # succeeds with the right key
    assert b"HTTP/app" in opened
    with pytest.raises(ValueError):
        krbcrypto.unseal(ntlm.nt_hash("WrongGuess"), st)
