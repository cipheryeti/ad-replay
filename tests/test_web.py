import json
import threading
import urllib.request

import pytest

from ad_replay import web


def test_build_payload_shapes_both_logs_and_diff():
    payload = web.build_payload(seed=1337, baseline="none", variant="protected_users")
    assert payload["baseline"]["defence"] == "none"
    assert payload["variant"]["defence"] == "protected_users"
    assert payload["baseline"]["events"][-1]["outcome"] == "ACCEPT"
    assert payload["variant"]["events"][-1]["outcome"] == "REJECT"
    assert payload["difference"]["number"] >= 1
    assert payload["difference"]["step"] == "dc"


def test_build_payload_long_password_has_null_difference():
    payload = web.build_payload(seed=1, baseline="none", variant="long_password")
    assert payload["difference"] is None


def test_build_payload_rejects_unknown_defence():
    with pytest.raises(ValueError):
        web.build_payload(seed=1, baseline="none", variant="nope")


def test_build_payload_lists_defences():
    payload = web.build_payload(seed=1, baseline="none", variant="none")
    names = [d["name"] for d in payload["defences"]]
    assert names[0] == "none"
    assert "long_password" in names


@pytest.fixture
def running_web():
    srv = web.make_web_server(port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address
    srv.shutdown()


def test_web_binds_loopback(running_web):
    assert running_web[0] == "127.0.0.1"


def test_index_served(running_web):
    host, port = running_web
    with urllib.request.urlopen(f"http://{host}:{port}/") as r:
        body = r.read().decode()
    assert r.status == 200
    assert "AD Replay" in body


def test_api_replay_returns_json(running_web):
    host, port = running_web
    url = f"http://{host}:{port}/api/replay?seed=5&baseline=none&variant=protected_users"
    with urllib.request.urlopen(url) as r:
        data = json.loads(r.read().decode())
    assert data["difference"]["step"] == "dc"
