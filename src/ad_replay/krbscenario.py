"""Three classic Kerberos attacks as seeded, replayable scenarios.

Each scenario runs the same attack twice — once with no defence, once with one
defence applied — and records every step in an :class:`~ad_replay.events.EventLog`
so ``replay`` can pinpoint the first difference, exactly like the NTLM stage.

Attacks: Pass the Ticket, Kerberoasting, Golden Ticket. All accounts are
fictional and everything runs in-process.
"""

from __future__ import annotations

from ad_replay import clock, events, kerberos, krbcrypto, ntlm

# A tiny offline "cracking" wordlist (lab stand-in for a real cracker).
_WORDLIST = [
    "123456",
    "password",
    "Password1",
    "Summer2026!",
    "Welcome1",
    "service",
]
_WEAK_SERVICE_PW = "Password1"  # present in the wordlist
_STRONG_SERVICE_PW = "f8K$2mX!9qZ@7wL#-not-in-any-wordlist-2026"


class _Base:
    name = "base"
    defences: list[str] = ["none"]
    labels: dict[str, str] = {}

    def __init__(self, seed: int = 1337) -> None:
        self.seed = seed

    def _check(self, defence: str) -> None:
        if defence not in self.defences:
            raise ValueError(f"unknown defence for {self.name}: {defence}")


class PassTheTicketScenario(_Base):
    name = "pass_the_ticket"
    defences = ["none", "short_lifetime"]
    labels = {"none": "No defence", "short_lifetime": "Short ticket lifetime"}

    def run(self, defence: str) -> events.EventLog:
        self._check(defence)
        log = events.EventLog()
        cl = clock.Clock(start_seconds=0)
        lifetime = 30 if defence == "short_lifetime" else 86400
        kdc = kerberos.KDC(cl, krbtgt_password="krbtgtPassSeed" + str(self.seed), ticket_lifetime=lifetime)
        kdc.add_user("alice", "LAB", "AliceP@ss1")
        kdc.add_service("HTTP/app", "Svc0nePw2")
        svc = kerberos.Service("HTTP/app", "Svc0nePw2", cl)

        tgt, sk = kdc.as_req("alice", "LAB", "AliceP@ss1")
        log.add("as", "client", "alice authenticates; KDC issues a TGT", detail={"account": "alice", "host": "WS-ALICE", "lifetime_s": lifetime})
        log.add("steal", "attacker", "Attacker steals alice's TGT from memory")

        # Time passes before the attacker reuses the ticket from another machine.
        cl.advance(120)
        at = {"account": "alice", "host": events.ATTACKER_HOST, "service": "HTTP/app"}
        log.add("wait", "attacker", "120s pass; attacker reuses the TGT elsewhere")

        try:
            st, svc_sk = kdc.tgs_req("alice", tgt, sk, "HTTP/app")
        except kerberos.TicketExpired:
            log.add("tgs", "kdc", "KDC rejects the stolen TGT", outcome="REJECT",
                    detail={**at, "reason": "ticket has expired"})
            return log
        log.add("tgs", "kdc", "KDC accepts the TGT and issues a service ticket", detail=at)
        result = svc.verify_ap_req("alice", st, svc_sk)
        log.add("ap", "service", "Service checks the service ticket",
                outcome="ACCEPT" if result.accepted else "REJECT", detail={**at, "reason": result.reason})
        return log


class KerberoastScenario(_Base):
    name = "kerberoasting"
    defences = ["none", "strong_service_password"]
    labels = {"none": "No defence (weak service password)",
              "strong_service_password": "Strong service password"}

    def run(self, defence: str) -> events.EventLog:
        self._check(defence)
        log = events.EventLog()
        cl = clock.Clock(start_seconds=0)
        service_pw = _STRONG_SERVICE_PW if defence == "strong_service_password" else _WEAK_SERVICE_PW
        kdc = kerberos.KDC(cl, krbtgt_password="krbtgtPassSeed" + str(self.seed), ticket_lifetime=86400)
        kdc.add_user("bob", "LAB", "BobP@ss22")
        kdc.add_service("MSSQL/db", service_pw)

        tgt, sk = kdc.as_req("bob", "LAB", "BobP@ss22")
        at = {"account": "bob", "host": "WS-BOB"}
        log.add("as", "client", "bob (any authenticated user) gets a TGT", detail=at)
        st, _ = kdc.tgs_req("bob", tgt, sk, "MSSQL/db")
        log.add("tgs", "kdc", "bob requests a service ticket for MSSQL/db",
                detail={**at, "service": "MSSQL/db", "note": "ticket is sealed with the service account key"})
        log.add("extract", "attacker", "Attacker takes the service ticket offline")

        # Offline brute force against the wordlist.
        cracked = None
        for candidate in _WORDLIST:
            try:
                krbcrypto.unseal(ntlm.nt_hash(candidate), st)
                cracked = candidate
                break
            except ValueError:
                continue
        if cracked is not None:
            log.add("offline_crack", "attacker", "Service password recovered from the wordlist",
                    outcome="SUCCESS", detail={"tried": len(_WORDLIST)})
        else:
            log.add("offline_crack", "attacker", "Service password not in the wordlist",
                    outcome="FAIL", detail={"tried": len(_WORDLIST)})
        return log


class GoldenTicketScenario(_Base):
    name = "golden_ticket"
    defences = ["none", "rotate_krbtgt"]
    labels = {"none": "No defence", "rotate_krbtgt": "Rotate krbtgt (twice)"}

    def run(self, defence: str) -> events.EventLog:
        self._check(defence)
        log = events.EventLog()
        cl = clock.Clock(start_seconds=0)
        kdc = kerberos.KDC(cl, krbtgt_password="krbtgtOldPass" + str(self.seed), ticket_lifetime=86400)
        kdc.add_service("CIFS/fileserver", "FileSvcPw3")
        svc = kerberos.Service("CIFS/fileserver", "FileSvcPw3", cl)

        forged = kdc.forge_tgt_for_test("evil-admin", "LAB", privileges=["domain-admin"])
        log.add("forge", "attacker", "Attacker forges a TGT with the stolen krbtgt hash",
                detail={"privileges": "domain-admin"})
        at = {"account": "evil-admin", "host": events.ATTACKER_HOST, "service": "CIFS/fileserver"}

        if defence == "rotate_krbtgt":
            kdc.rotate_krbtgt("krbtgtNewPass1-" + str(self.seed))
            kdc.rotate_krbtgt("krbtgtNewPass2-" + str(self.seed))

        try:
            st, svc_sk = kdc.tgs_req("evil-admin", forged.tgt, forged.session_key, "CIFS/fileserver")
        except ValueError:
            log.add("tgs", "kdc", "KDC cannot open the forged TGT", outcome="REJECT",
                    detail={**at, "reason": "krbtgt was rotated twice, so the forged TGT no longer opens"})
            return log
        log.add("tgs", "kdc", "KDC accepts the forged TGT and issues a service ticket", detail=at)
        result = svc.verify_ap_req("evil-admin", st, svc_sk)
        log.add("ap", "service", "Service accepts the attacker as domain-admin",
                outcome="ACCEPT" if result.accepted else "REJECT", detail={**at, "reason": result.reason})
        return log


SCENARIOS = {
    "pass_the_ticket": PassTheTicketScenario,
    "kerberoasting": KerberoastScenario,
    "golden_ticket": GoldenTicketScenario,
}


def replay(scen, baseline: str, variant: str):
    """Run a scenario under two defences and return (log_a, log_b, diff)."""
    log_a = scen.run(baseline)
    log_b = scen.run(variant)
    return log_a, log_b, events.first_difference(log_a, log_b)
