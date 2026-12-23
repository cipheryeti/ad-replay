"""HTTP transport for the NTLM authentication exchange (lab only, 127.0.0.1).

The server exposes one protected resource at ``/`` and drives the three-step
NTLM handshake over HTTP, the way a real NTLM-over-HTTP endpoint does:

    1. no Authorization            -> 401, ``WWW-Authenticate: NTLM``
    2. NTLM NEGOTIATE (type 1)     -> 401, ``WWW-Authenticate: NTLM <challenge>``
    3. NTLM AUTHENTICATE (type 3)  -> 200 if the DC accepts, else 401

The per-connection server challenge is kept on the handler instance, which the
standard library reuses for successive requests on one keep-alive connection.
Everything binds to 127.0.0.1 only; there is no option to target another host.
"""

from __future__ import annotations

import base64
import binascii
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from ad_replay import dc as dc_module
from ad_replay import ntlm

LAB_DOMAIN = "Domain"
LAB_SERVER = "Server"


class LabServer(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second process share a port that is in use.
    allow_reuse_address = os.name != "nt"


def make_server(
    dc: dc_module.DC,
    host: str = "127.0.0.1",
    port: int = 0,
    challenge_fn: Callable[[], bytes] | None = None,
) -> ThreadingHTTPServer:
    """Build an HTTP server bound to loopback that authenticates via the DC.

    ``host`` is forced to 127.0.0.1 — this is a lab and must never listen on a
    routable address. ``challenge_fn`` returns the 8-byte server challenge; it
    defaults to ``os.urandom`` (a fresh challenge per connection) and can be
    overridden with a seeded source for deterministic replay.
    """
    if host != "127.0.0.1":
        raise ValueError("AD Replay binds to 127.0.0.1 only")

    gen_challenge = challenge_fn or (lambda: os.urandom(8))
    target_info = ntlm.build_target_info(LAB_DOMAIN, LAB_SERVER)

    class Handler(BaseHTTPRequestHandler):
        # HTTP/1.1 keep-alive: successive handshake requests stay on one
        # connection, so the per-connection server challenge survives.
        protocol_version = "HTTP/1.1"
        server_challenge: bytes | None = None

        def log_message(self, *args) -> None:  # silence test output
            pass

        def _send(self, status: int, www_auth: str | None = None) -> None:
            self.send_response(status)
            if www_auth is not None:
                self.send_header("WWW-Authenticate", www_auth)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization")
            if not auth:
                self._send(401, "NTLM")
                return
            if not auth.startswith("NTLM "):
                self._send(400)
                return
            try:
                blob = base64.b64decode(auth[5:].strip(), validate=True)
            except (binascii.Error, ValueError):
                self._send(400)
                return
            if len(blob) < 12 or blob[:8] != ntlm.SIGNATURE:
                self._send(400)
                return

            msg_type = int.from_bytes(blob[8:12], "little")
            if not dc.ntlm_enabled:
                self._send(403)
                return
            if msg_type == ntlm.NEGOTIATE:
                self.server_challenge = gen_challenge()
                challenge = ntlm.encode_challenge(
                    self.server_challenge, target_info, ntlm.CHALLENGE_FLAGS_DEFAULT
                )
                self._send(401, "NTLM " + base64.b64encode(challenge).decode())
                return
            if msg_type == ntlm.AUTHENTICATE:
                # One challenge is good for one attempt.
                challenge, self.server_challenge = self.server_challenge, None
                if challenge is None:
                    self._send(400)
                    return
                try:
                    authenticate = ntlm.parse_authenticate(blob)
                except ValueError:
                    self._send(400)
                    return
                result = dc.verify(authenticate, challenge)
                self._send(200 if result.accepted else 401)
                return
            self._send(400)

    return LabServer((host, port), Handler)


def main() -> None:
    """Run a lab server with one fictional account on an ephemeral port."""
    dc = dc_module.DC()
    dc.add_user("User", "Domain", "Password")
    srv = make_server(dc, port=8899)
    print(f"ad-replay server on http://127.0.0.1:{srv.server_address[1]} (lab only)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
