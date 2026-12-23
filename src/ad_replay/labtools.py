"""The single, whitelisted entry point for running a scenario.

The AI attacker is only ever allowed to call :func:`run_scenario`. There is no
shell, no filesystem and no network tool anywhere in this surface — the attacker
can choose which lab attack to run under which defence, and nothing else.
"""

from __future__ import annotations

from ad_replay import events, krbscenario, scenario

# Known ground truth for each scenario, used by the detector and scoring.
_NTLM = {"pass_the_hash"}
SCENARIO_NAMES = ["pass_the_hash", *krbscenario.SCENARIOS.keys()]


def run_scenario(name: str, defence: str, seed: int = 1337) -> events.EventLog:
    """Run a named scenario under a defence and return its event log."""
    if name == "pass_the_hash":
        return scenario.PassTheHashScenario(seed=seed).run(defence)
    if name in krbscenario.SCENARIOS:
        return krbscenario.SCENARIOS[name](seed=seed).run(defence)
    raise ValueError(f"unknown scenario: {name}")


def defences_for(name: str) -> list[str]:
    if name == "pass_the_hash":
        return scenario.DEFENCES
    if name in krbscenario.SCENARIOS:
        return krbscenario.SCENARIOS[name]().defences
    raise ValueError(f"unknown scenario: {name}")
