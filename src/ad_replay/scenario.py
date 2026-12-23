"""Seeded Pass-the-Hash scenarios and the replay that changes one defence.

A scenario is fully determined by its seed: the server challenge, the client
challenge and the timestamp all derive from it, so the same seed produces the
same event log byte-for-byte. Each run applies exactly one defence from
:data:`DEFENCES` and records every step in an :class:`~ad_replay.events.EventLog`.

``replay`` runs the same scenario under two defences and reports the first event
where they diverge — the single changed defence is therefore the cause.

All accounts and passwords here are fictional; everything runs in-process.
"""

from __future__ import annotations

import hashlib

from ad_replay import clock, dc as dc_module, events, ntlm

DEFENCES = [
    "none",
    "ntlm_disabled",
    "protected_users",
    "password_changed",
    "long_password",
]

# A short, human description per defence, for the UI.
DEFENCE_LABELS = {
    "none": "No defence",
    "ntlm_disabled": "NTLM disabled",
    "protected_users": "Account in Protected Users",
    "password_changed": "Password changed (old hash stolen)",
    "long_password": "Password is just longer",
}

# Fictional lab account and passwords.
_USER = "Administrator"
_DOMAIN = "LAB"
_CURRENT_PASSWORD = "Summer2026!"
_ROTATED_PASSWORD = "Winter2027?Rotated"
_LONG_PASSWORD = "correct horse battery staple elephant velvet 2026"


def _derive(seed: int, label: str, n: int) -> bytes:
    """Deterministically derive ``n`` bytes from the seed and a label."""
    material = hashlib.sha256(f"{seed}:{label}".encode()).digest()
    return material[:n]


class PassTheHashScenario:
    def __init__(self, seed: int = 1337) -> None:
        self.seed = seed

    # --- per-defence setup -------------------------------------------------
    def _setup(self, defence: str) -> tuple[dc_module.DC, bytes]:
        """Return (configured DC, the NT hash the attacker holds)."""
        if defence not in DEFENCES:
            raise ValueError(f"unknown defence: {defence}")

        stored_password = _CURRENT_PASSWORD
        attacker_password = _CURRENT_PASSWORD
        ntlm_enabled = True
        protected = False

        if defence == "ntlm_disabled":
            ntlm_enabled = False
        elif defence == "protected_users":
            protected = True
        elif defence == "password_changed":
            # The password was rotated; the attacker still holds the OLD hash.
            stored_password = _ROTATED_PASSWORD
            attacker_password = _CURRENT_PASSWORD
        elif defence == "long_password":
            stored_password = _LONG_PASSWORD
            attacker_password = _LONG_PASSWORD

        dc = dc_module.DC(ntlm_enabled=ntlm_enabled)
        dc.add_user(_USER, _DOMAIN, stored_password)
        if protected:
            dc.protect_user(_USER, _DOMAIN)
        attacker_hash = ntlm.nt_hash(attacker_password)
        return dc, attacker_hash

    # --- run ---------------------------------------------------------------
    def run(self, defence: str) -> events.EventLog:
        dc, attacker_hash = self._setup(defence)
        log = events.EventLog()

        server_challenge = _derive(self.seed, "server", 8)
        client_challenge = _derive(self.seed, "client", 8)
        cl = clock.Clock(start_seconds=self.seed % 100000)
        timestamp = cl.now()
        target_info = ntlm.build_target_info("LAB", "DC01")

        # Step 1: the attacker's client sends NEGOTIATE.
        log.add(
            step="negotiate",
            actor="client",
            summary="Client sends NTLM NEGOTIATE",
        )

        # Step 2: the server either refuses NTLM or issues a CHALLENGE.
        if not dc.ntlm_enabled:
            log.add(
                step="challenge",
                actor="server",
                summary="Server refuses: NTLM is disabled by policy",
                outcome="REFUSED",
                detail={"reason": "NTLM disabled"},
            )
            return log
        log.add(
            step="challenge",
            actor="server",
            summary="Server sends CHALLENGE with a fresh server challenge",
            detail={"server_challenge": server_challenge.hex()},
        )

        # Step 3: the client builds the response from the stolen hash only.
        response_key = ntlm.ntowfv2(_USER, _DOMAIN, attacker_hash)
        temp = ntlm.build_temp(timestamp, client_challenge, target_info)
        _, nt_response = ntlm.ntlmv2_response(response_key, server_challenge, temp)
        authenticate = ntlm.parse_authenticate(
            ntlm.encode_authenticate(
                _USER, _DOMAIN, events.ATTACKER_HOST, nt_response, ntlm.AUTH_FLAGS_DEFAULT
            )
        )
        log.add(
            step="authenticate",
            actor="client",
            summary="Client sends AUTHENTICATE (built from the stolen NT hash, no password)",
            detail={"account": _USER, "host": events.ATTACKER_HOST, "nt_proof_str": nt_response[:16].hex()},
        )

        # Step 4: the DC decides.
        result = dc.verify(authenticate, server_challenge)
        log.add(
            step="dc",
            actor="dc",
            summary="DC verifies the NTProofStr against its stored hash",
            outcome="ACCEPT" if result.accepted else "REJECT",
            detail={"reason": result.reason},
        )
        return log


def replay(
    scen: PassTheHashScenario, baseline: str, variant: str
) -> tuple[events.EventLog, events.EventLog, events.Difference | None]:
    """Run ``scen`` under two defences and return (baseline_log, variant_log, diff)."""
    log_a = scen.run(baseline)
    log_b = scen.run(variant)
    return log_a, log_b, events.first_difference(log_a, log_b)
