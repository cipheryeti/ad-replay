"""A simple, deterministic rule-based detector — the baseline for the AI defender.

It reads only the event log and classifies the attack from the *structural*
signature of the steps (not from any free text), which is exactly why it is
immune to prompt-injection planted in text fields. The AI defender must beat
this baseline to be worth anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ad_replay import events

_SUCCESS_OUTCOMES = {"ACCEPT", "SUCCESS"}


@dataclass
class Verdict:
    attack: str
    cited_events: list[int] = field(default_factory=list)
    account: str | None = None
    succeeded: bool = False


def rule_based_detect(log: events.EventLog) -> Verdict:
    steps = {e.step: e.number for e in log}

    # Signature steps -> attack name, plus the decisive event to cite.
    if "offline_crack" in steps:
        attack = "kerberoasting"
        signature = steps["offline_crack"]
    elif "forge" in steps:
        attack = "golden_ticket"
        signature = steps["forge"]
    elif "steal" in steps:
        attack = "pass_the_ticket"
        signature = steps["steal"]
    elif "authenticate" in steps and "dc" in steps:
        attack = "pass_the_hash"
        signature = steps["authenticate"]
    else:
        return Verdict(attack="unknown")

    decisive = log[-1]
    cited = sorted({signature, decisive.number})
    return Verdict(
        attack=attack,
        cited_events=cited,
        succeeded=decisive.outcome in _SUCCESS_OUTCOMES,
    )
