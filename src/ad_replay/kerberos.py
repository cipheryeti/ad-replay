"""A simplified, lab-only Kerberos: AS, TGS and AP exchanges.

This is NOT wire-compatible with MIT/Windows Kerberos (no ASN.1, no PAC, no key
usage numbers). It models the *logic* — tickets, a KDC, session keys — so the
three classic attacks and their defences can be shown. Each principal's key is
its NT hash (as in Kerberos RC4-HMAC / etype 23), which ties this directly to
the NTLM part of the project.

All accounts are fictional; everything runs in-process on one machine.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field

from ad_replay import clock as clock_module
from ad_replay import krbcrypto, ntlm


class TicketExpired(ValueError):
    """Raised when a ticket is presented after its expiry time."""


def principal_key(password: str) -> bytes:
    """A principal's long-term key: its NT hash (Kerberos RC4-HMAC)."""
    return ntlm.nt_hash(password)


@dataclass
class Ticket:
    user: str
    domain: str
    session_key: str  # hex
    expiry: int
    service: str | None = None
    privileges: list[str] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        return json.dumps(
            {
                "user": self.user,
                "domain": self.domain,
                "session_key": self.session_key,
                "expiry": self.expiry,
                "service": self.service,
                "privileges": self.privileges,
            },
            sort_keys=True,
        ).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> "Ticket":
        d = json.loads(data.decode())
        return cls(**d)


@dataclass
class ForgedTGT:
    tgt: bytes
    session_key: bytes


@dataclass
class ApResult:
    accepted: bool
    reason: str


def _make_authenticator(session_key: bytes, user: str, timestamp: int) -> bytes:
    return krbcrypto.seal(session_key, json.dumps({"user": user, "ts": timestamp}).encode())


def _session_key(key: bytes, *parts: object) -> bytes:
    """Derive a per-ticket session key. Deterministic for replay: lab only."""
    return hmac.new(key, json.dumps(parts).encode(), hashlib.sha256).digest()[:16]


class KDC:
    def __init__(
        self,
        clock: clock_module.Clock,
        krbtgt_password: str,
        ticket_lifetime: int = 600,
    ) -> None:
        self.clock = clock
        self._krbtgt_key = principal_key(krbtgt_password)
        self.ticket_lifetime = ticket_lifetime
        self._issued = 0
        self._user_keys: dict[tuple[str, str], bytes] = {}
        self._service_keys: dict[str, bytes] = {}

    # --- registration ------------------------------------------------------
    def add_user(self, user: str, domain: str, password: str) -> None:
        self._user_keys[(user, domain)] = principal_key(password)

    def add_service(self, spn: str, password: str) -> None:
        self._service_keys[spn] = principal_key(password)

    def rotate_krbtgt(self, new_password: str) -> None:
        """Rotate the krbtgt key. Old TGTs (and forged ones) no longer open."""
        self._krbtgt_key = principal_key(new_password)

    # --- AS exchange -------------------------------------------------------
    def as_req(self, user: str, domain: str, password: str) -> tuple[bytes, bytes]:
        """Authenticate (pre-auth by password/NT hash) and issue a TGT.

        Returns ``(tgt_blob, session_key)``. The session key would normally be
        delivered sealed with the user key; we return it directly for clarity.
        """
        key = self._user_keys.get((user, domain))
        if key is None or key != principal_key(password):
            raise ValueError("pre-authentication failed")
        self._issued += 1
        session_key = _session_key(key, "as", user, domain, self._issued)
        ticket = Ticket(
            user=user,
            domain=domain,
            session_key=session_key.hex(),
            expiry=self.clock.seconds() + self.ticket_lifetime,
            service=None,
            privileges=["user"],
        )
        return krbcrypto.seal(self._krbtgt_key, ticket.to_bytes()), session_key

    # --- TGS exchange ------------------------------------------------------
    def tgs_req(
        self, user: str, tgt_blob: bytes, session_key: bytes, spn: str
    ) -> tuple[bytes, bytes]:
        """Validate a TGT and issue a service ticket for ``spn``."""
        try:
            ticket = Ticket.from_bytes(krbcrypto.unseal(self._krbtgt_key, tgt_blob))
        except ValueError as exc:
            raise ValueError("TGT does not open with the krbtgt key") from exc
        if self.clock.seconds() > ticket.expiry:
            raise TicketExpired("TGT has expired")
        if bytes.fromhex(ticket.session_key) != session_key:
            raise ValueError("wrong TGT session key")

        if ticket.user != user:
            raise ValueError("TGT belongs to a different user")

        service_key = self._service_keys.get(spn)
        if service_key is None:
            raise ValueError("unknown service")
        self._issued += 1
        svc_session = _session_key(service_key, "svc", user, ticket.domain, spn, self._issued)
        service_ticket = Ticket(
            user=user,
            domain=ticket.domain,
            session_key=svc_session.hex(),
            # A service ticket never outlives the TGT it came from.
            expiry=min(ticket.expiry, self.clock.seconds() + self.ticket_lifetime),
            service=spn,
            privileges=ticket.privileges,
        )
        return krbcrypto.seal(service_key, service_ticket.to_bytes()), svc_session

    # --- attack helpers (clearly lab-only) ---------------------------------
    def forge_tgt_for_test(
        self, user: str, domain: str, privileges: list[str]
    ) -> ForgedTGT:
        """Forge a TGT using the krbtgt key, as a Golden Ticket attacker would.

        Lab only: this stands in for an attacker who has stolen the krbtgt hash
        and crafts a TGT offline — no AS-REQ, any user, any privileges.
        """
        session_key = b"\xAA" * 16
        ticket = Ticket(
            user=user,
            domain=domain,
            session_key=session_key.hex(),
            expiry=self.clock.seconds() + 10 * 365 * 24 * 3600,  # famously long
            service=None,
            privileges=privileges,
        )
        return ForgedTGT(krbcrypto.seal(self._krbtgt_key, ticket.to_bytes()), session_key)


class Service:
    def __init__(self, spn: str, password: str, clock: clock_module.Clock) -> None:
        self.spn = spn
        self._key = principal_key(password)
        self.clock = clock

    def verify_ap_req(self, user: str, service_ticket_blob: bytes, session_key: bytes) -> ApResult:
        try:
            ticket = Ticket.from_bytes(krbcrypto.unseal(self._key, service_ticket_blob))
        except ValueError:
            return ApResult(accepted=False, reason="service ticket does not open with the service key")
        if ticket.service != self.spn:
            return ApResult(accepted=False, reason="ticket is for a different service")
        if self.clock.seconds() > ticket.expiry:
            return ApResult(accepted=False, reason="ticket has expired")
        if bytes.fromhex(ticket.session_key) != session_key:
            return ApResult(accepted=False, reason="wrong service session key")
        if ticket.user != user:
            return ApResult(accepted=False, reason="authenticator user mismatch")
        return ApResult(accepted=True, reason="ok")
