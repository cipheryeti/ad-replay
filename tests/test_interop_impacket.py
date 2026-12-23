"""Independent check: Impacket's NTLM client authenticates against our server.

If our own client and our own server share a bug, they could still agree. A
third-party implementation closing the loop is much stronger evidence that our
messages really are NTLM. We drive Impacket's own NTLM message builders through
our HTTP server and require a 200.

Impacket uses a live timestamp and a random client challenge, so this also
exercises that our DC verifies using the ``temp`` from the incoming message
rather than any fixed value.
"""

import base64
import http.client
import threading

import pytest

from ad_replay import dc, server

impacket_ntlm = pytest.importorskip(
    "impacket.ntlm", reason="impacket not installed (e.g. quarantined by AV)"
)


@pytest.fixture
def running_server():
    d = dc.DC()
    d.add_user("User", "Domain", "Password")
    srv = server.make_server(d, port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address
    srv.shutdown()


def test_impacket_client_authenticates(running_server):
    host, port = running_server
    conn = http.client.HTTPConnection(host, port)
    try:
        # Step 1/2: send Impacket's NEGOTIATE, receive our CHALLENGE.
        type1 = impacket_ntlm.getNTLMSSPType1(workstation="COMPUTER", domain="Domain")
        conn.request(
            "GET",
            "/",
            headers={"Authorization": "NTLM " + base64.b64encode(type1.getData()).decode()},
        )
        resp = conn.getresponse()
        resp.read()
        www = resp.getheader("WWW-Authenticate", "")
        assert www.startswith("NTLM ")
        type2 = base64.b64decode(www[5:].strip())

        # Step 3: Impacket builds AUTHENTICATE; our server + DC must accept it.
        type3, _session_key = impacket_ntlm.getNTLMSSPType3(
            type1, type2, "User", "Password", "Domain"
        )
        conn.request(
            "GET",
            "/",
            headers={"Authorization": "NTLM " + base64.b64encode(type3.getData()).decode()},
        )
        final = conn.getresponse()
        final.read()
        assert final.status == 200
    finally:
        conn.close()
