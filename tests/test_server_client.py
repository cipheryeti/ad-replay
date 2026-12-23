import threading

import pytest

from ad_replay import client, dc, ntlm, server
from tests.fixtures import ms_nlmp as v


@pytest.fixture
def running_server():
    d = dc.DC()
    d.add_user("User", "Domain", "Password")
    srv = server.make_server(d, port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address  # (host, port)
    srv.shutdown()


def test_server_binds_to_loopback_only(running_server):
    host, _port = running_server
    assert host == "127.0.0.1"


def test_login_with_password_succeeds(running_server):
    host, port = running_server
    assert client.login(
        host, port, "User", "Domain", password="Password",
        timestamp=v.TIMESTAMP, client_challenge=v.CLIENT_CHALLENGE,
    )


def test_pass_the_hash_login_without_password(running_server):  # the core claim
    host, port = running_server
    assert client.login(
        host, port, "User", "Domain", nt_hash=v.NT_HASH,
        timestamp=v.TIMESTAMP, client_challenge=v.CLIENT_CHALLENGE,
    )


def test_wrong_hash_fails(running_server):
    host, port = running_server
    bad = ntlm.nt_hash("Nope")
    assert not client.login(
        host, port, "User", "Domain", nt_hash=bad,
        timestamp=v.TIMESTAMP, client_challenge=v.CLIENT_CHALLENGE,
    )


def test_client_requires_exactly_one_credential(running_server):
    host, port = running_server
    with pytest.raises(ValueError):
        client.login(
            host, port, "User", "Domain",
            timestamp=v.TIMESTAMP, client_challenge=v.CLIENT_CHALLENGE,
        )
    with pytest.raises(ValueError):
        client.login(
            host, port, "User", "Domain", password="Password", nt_hash=v.NT_HASH,
            timestamp=v.TIMESTAMP, client_challenge=v.CLIENT_CHALLENGE,
        )


def test_malformed_authorization_returns_400(running_server):
    import http.client

    host, port = running_server
    conn = http.client.HTTPConnection(host, port)
    conn.request("GET", "/", headers={"Authorization": "NTLM not@@base64!!"})
    assert conn.getresponse().status == 400
    conn.close()
