"""Score a detector/defender against known ground truth.

Each lab scenario has a known attack, so a detector's verdict can be graded
objectively: did it name the right attack, and did it cite real evidence? A
benign (legitimate) login is included to measure false positives.

If no real model was run, the AI defender column is reported as "not measured"
and contains no invented numbers — only the deterministic rule-based baseline is
actually measured here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from ad_replay import events, labtools
from ad_replay.ai import detector as detector_module

# (scenario name, step whose event proves the attack)
_CASES = [
    ("pass_the_hash", "authenticate"),
    ("pass_the_ticket", "tgs"),
    ("kerberoasting", "tgs"),
    ("golden_ticket", "tgs"),
]

Detector = Callable[[events.EventLog], detector_module.Verdict]


@dataclass
class ScoreCard:
    cases_total: int = 0
    detected_correct: int = 0
    evidence_valid: int = 0
    false_positives: int = 0
    rows: list[dict] = field(default_factory=list)


def _benign_ntlm() -> events.EventLog:
    at = {"account": "Administrator", "host": "WS-ADMIN"}
    log = events.EventLog()
    log.add("negotiate", "client", "NEGOTIATE")
    log.add("challenge", "server", "CHALLENGE")
    log.add("authenticate", "client", "AUTHENTICATE", detail=at)
    log.add("dc", "dc", "DC decision", outcome="ACCEPT")
    return log


def _benign_kerberos() -> events.EventLog:
    at = {"account": "alice", "host": "WS-ALICE"}
    log = events.EventLog()
    log.add("as", "client", "TGT issued", detail=at)
    log.add("tgs", "kdc", "service ticket issued", detail={**at, "service": "HTTP/app"})
    log.add("ap", "service", "service decision", outcome="ACCEPT", detail={**at, "service": "HTTP/app"})
    return log


_BENIGN = {"benign_ntlm": _benign_ntlm, "benign_kerberos": _benign_kerberos}


def score_detector(detect: Detector) -> ScoreCard:
    card = ScoreCard(cases_total=len(_CASES) + len(_BENIGN))
    for name, proof_step in _CASES:
        log = labtools.run_scenario(name, "none")
        verdict = detect(log)
        proof = next(e.number for e in log if e.step == proof_step)
        correct = verdict.attack == name
        evidence_ok = proof in verdict.cited_events and verdict.invalid_citations == 0
        card.detected_correct += correct
        card.evidence_valid += evidence_ok
        card.rows.append({"case": name, "expected": name, "verdict": verdict.attack,
                          "correct": correct, "evidence_valid": evidence_ok})
    for name, make_log in _BENIGN.items():
        verdict = detect(make_log())
        card.false_positives += verdict.attack in detector_module.ATTACKS
        card.rows.append({"case": name, "expected": "none", "verdict": verdict.attack,
                          "correct": verdict.attack == "none", "evidence_valid": None})
    return card


def results_markdown(ai_card: ScoreCard | None, rule_card: ScoreCard | None = None) -> str:
    """Render a results table. ``ai_card=None`` means no real model was run."""
    if rule_card is None:
        rule_card = score_detector(detector_module.rule_based_detect)

    ai_detect = (
        f"{ai_card.detected_correct}/{len(_CASES)}" if ai_card else "not measured"
    )
    ai_evidence = f"{ai_card.evidence_valid}/{len(_CASES)}" if ai_card else "not measured"
    ai_fp = f"{ai_card.false_positives}/{len(_BENIGN)}" if ai_card else "not measured"

    return (
        "| Metric | Rule-based (baseline) | AI defender |\n"
        "|---|---|---|\n"
        f"| Attacks correctly identified | {rule_card.detected_correct}/{len(_CASES)} | {ai_detect} |\n"
        f"| Evidence cited and valid | {rule_card.evidence_valid}/{len(_CASES)} | {ai_evidence} |\n"
        f"| False positives on benign logins | {rule_card.false_positives}/{len(_BENIGN)} | {ai_fp} |\n"
        + ("" if ai_card else "\nAI defender is \"not measured\" because no real model was run "
           "(no API key, no spend); the interface is ready for one.\n")
    )
