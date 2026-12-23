"""Defences and limits must hold in the components, not only in the scenarios."""

import http.client
import threading

import pytest

from ad_replay import client, clock, dc, kerberos, ntlm, server

LOGIN = dict(password="pw", timestamp=bytes(8), client_challenge=bytes(8))


def _serve(d):
    srv = server.make_server(d)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize("enabled", [True, False])
def test_ntlm_switch_is_enforced_by_the_server(enabled):
    d = dc.DC(ntlm_enabled=enabled)
    d.add_user("U", "LAB", "pw")
    srv = _serve(d)
    try:
        assert client.login("127.0.0.1", srv.server_address[1], "U", "LAB", **LOGIN) is enabled
    finally:
        srv.shutdown()
        srv.server_close()


def test_client_refuses_other_hosts():
    with pytest.raises(ValueError):
        client.login("192.0.2.1", 80, "U", "LAB", **LOGIN)


def test_one_challenge_allows_one_attempt():
    d = dc.DC()
    d.add_user("U", "LAB", "pw")
    srv = _serve(d)
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1])
    try:
        conn.request("GET", "/", headers=client._ntlm_header(ntlm.encode_negotiate()))
        conn.getresponse().read()
        message = ntlm.encode_authenticate("U", "LAB", "WS", bytes(48), ntlm.AUTH_FLAGS_DEFAULT)
        statuses = []
        for _ in range(2):
            conn.request("GET", "/", headers=client._ntlm_header(message))
            resp = conn.getresponse()
            resp.read()
            statuses.append(resp.status)
        assert statuses == [401, 400]
    finally:
        conn.close()
        srv.shutdown()
        srv.server_close()


def test_two_servers_cannot_share_a_port():
    srv = server.make_server(dc.DC())
    try:
        with pytest.raises(OSError):
            server.make_server(dc.DC(), port=srv.server_address[1])
    finally:
        srv.server_close()


def test_protected_users_ignores_domain_case_and_rejects_unknown_accounts():
    d = dc.DC()
    d.add_user("U", "LAB", "pw")
    d.protect_user("u", "lab")
    message = ntlm.parse_authenticate(
        ntlm.encode_authenticate("U", "LAB", "WS", bytes(48), ntlm.AUTH_FLAGS_DEFAULT)
    )
    assert d.verify(message, bytes(8)).reason == "account is in Protected Users"
    with pytest.raises(ValueError):
        d.protect_user("nobody", "LAB")


@pytest.fixture
def kdc():
    k = kerberos.KDC(clock.Clock(), "krbtgt-pw", ticket_lifetime=30)
    k.add_user("admin1", "LAB", "p1")
    k.add_user("admin2", "LAB", "p2")
    k.add_service("HTTP/app", "svc")
    return k


def test_tgt_is_bound_to_its_user(kdc):
    tgt, key = kdc.as_req("admin1", "LAB", "p1")
    with pytest.raises(ValueError):
        kdc.tgs_req("admin2", tgt, key, "HTTP/app")


def test_kdc_rejects_a_domain_it_does_not_know(kdc):
    with pytest.raises(ValueError):
        kdc.as_req("admin1", "OTHER", "p1")


def test_session_keys_differ_per_user(kdc):
    keys = {kdc.tgs_req(u, *kdc.as_req(u, "LAB", p), "HTTP/app")[1]
            for u, p in (("admin1", "p1"), ("admin2", "p2"))}
    assert len(keys) == 2


def test_service_ticket_does_not_outlive_its_tgt(kdc):
    tgt, key = kdc.as_req("admin1", "LAB", "p1")
    kdc.clock.advance(29)
    ticket, service_key = kdc.tgs_req("admin1", tgt, key, "HTTP/app")
    kdc.clock.advance(2)
    service = kerberos.Service("HTTP/app", "svc", kdc.clock)
    assert service.verify_ap_req("admin1", ticket, service_key).reason == "ticket has expired"
