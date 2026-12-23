"""A simple, deterministic rule-based detector: the baseline for the AI defender.

It uses only :func:`ad_replay.events.defender_view`, so it never sees the
attacker's own steps or any descriptive text. The AI defender gets the same view.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ad_replay import events

ATTACKS = ("pass_the_hash", "pass_the_ticket", "kerberoasting", "golden_ticket")
_SUCCESS_OUTCOMES = {"ACCEPT", "SUCCESS"}


@dataclass
class Verdict:
    attack: str  # one of ATTACKS, "none", or "invalid" (unusable model answer)
    cited_events: list[int] = field(default_factory=list)
    account: str | None = None
    succeeded: bool = False
    invalid_citations: int = 0


def rule_based_detect(log: events.EventLog) -> Verdict:
    view = events.defender_view(log)
    steps = {e.step: e for e in view}
    as_, tgs, ntlm = steps.get("as"), steps.get("tgs"), steps.get("authenticate")

    if tgs and not as_:
        attack, proof = "golden_ticket", [tgs]  # a TGT this KDC never issued
    elif tgs and as_.detail.get("host") != tgs.detail.get("host"):
        attack, proof = "pass_the_ticket", [as_, tgs]  # one TGT, two machines
    elif tgs and "ap" not in steps:
        attack, proof = "kerberoasting", [tgs]  # service ticket never used
    elif ntlm and ntlm.detail.get("host") != events.USUAL_HOST.get(ntlm.detail.get("account")):
        attack, proof = "pass_the_hash", [ntlm]  # NTLM from an unusual machine
    else:
        return Verdict(attack="none")

    return Verdict(
        attack=attack,
        cited_events=[e.number for e in proof],
        account=proof[-1].detail.get("account"),
        succeeded=view[-1].outcome in _SUCCESS_OUTCOMES,
    )
