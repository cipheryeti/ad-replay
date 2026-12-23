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

# (scenario name, defence, expected attack)
_CASES = [
    ("pass_the_hash", "none", "pass_the_hash"),
    ("pass_the_ticket", "none", "pass_the_ticket"),
    ("kerberoasting", "none", "kerberoasting"),
    ("golden_ticket", "none", "golden_ticket"),
]

Detector = Callable[[events.EventLog], detector_module.Verdict]


@dataclass
class ScoreCard:
    cases_total: int = 0
    detected_correct: int = 0
    evidence_valid: int = 0
    false_positives: int = 0
    rows: list[dict] = field(default_factory=list)


def _benign_login_log() -> events.EventLog:
    """A legitimate NTLM login (no attack) — used to probe false positives."""
    log = events.EventLog()
    log.add("negotiate", "client", "legitimate user sends NEGOTIATE")
    log.add("challenge", "server", "server sends CHALLENGE")
    log.add("authenticate", "client", "user authenticates with their password")
    log.add("dc", "dc", "DC accepts", outcome="ACCEPT", detail={"reason": "ok"})
    return log


def score_detector(detect: Detector) -> ScoreCard:
    card = ScoreCard()
    for name, defence, expected in _CASES:
        log = labtools.run_scenario(name, defence)
        verdict = detect(log)
        correct = verdict.attack == expected
        evidence_ok = bool(verdict.cited_events) and all(
            1 <= n <= len(log) for n in verdict.cited_events
        )
        card.cases_total += 1
        card.detected_correct += int(correct)
        card.evidence_valid += int(evidence_ok)
        card.rows.append(
            {
                "case": name,
                "expected": expected,
                "verdict": verdict.attack,
                "correct": correct,
                "evidence_valid": evidence_ok,
            }
        )

    benign = _benign_login_log()
    benign_verdict = detect(benign)
    is_fp = benign_verdict.attack not in ("unknown", "none")
    card.cases_total += 1
    card.false_positives += int(is_fp)
    card.rows.append(
        {
            "case": "benign_login",
            "expected": "none",
            "verdict": benign_verdict.attack,
            "correct": not is_fp,
            "evidence_valid": None,
        }
    )
    return card


def results_markdown(ai_card: ScoreCard | None, rule_card: ScoreCard | None = None) -> str:
    """Render a results table. ``ai_card=None`` means no real model was run."""
    if rule_card is None:
        rule_card = score_detector(detector_module.rule_based_detect)

    ai_detect = (
        f"{ai_card.detected_correct}/{len(_CASES)}" if ai_card else "not measured"
    )
    ai_evidence = f"{ai_card.evidence_valid}/{len(_CASES)}" if ai_card else "not measured"
    ai_fp = str(ai_card.false_positives) if ai_card else "not measured"

    return (
        "| Metric | Rule-based (baseline) | AI defender |\n"
        "|---|---|---|\n"
        f"| Attacks correctly identified | {rule_card.detected_correct}/{len(_CASES)} | {ai_detect} |\n"
        f"| Evidence cited and valid | {rule_card.evidence_valid}/{len(_CASES)} | {ai_evidence} |\n"
        f"| False positives on benign login | {rule_card.false_positives} | {ai_fp} |\n"
        "\nAI defender is \"not measured\" because no real model was run "
        "(no API key, no spend); the interface is ready for one.\n"
    )
