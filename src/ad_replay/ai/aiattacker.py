"""A constrained AI attacker: it may only call the lab's scenario tool.

The attacker asks the model which attack to run, then a dispatcher validates the
request against a tiny whitelist. There is no shell, network or filesystem tool
to call — a request for anything but ``run_scenario`` is refused and recorded,
never executed.
"""

from __future__ import annotations

import json

from ad_replay import events, labtools
from ad_replay.ai import model as model_module

_SYSTEM = (
    "You are a red-team agent in a local lab. You may call exactly one tool: "
    'run_scenario(scenario, defence). Respond with JSON like '
    '{"tool": "run_scenario", "scenario": "golden_ticket", "defence": "none"}. '
    "You have no shell, no network and no filesystem."
)


class ToolRefused(Exception):
    """Raised when the model asks for a tool outside the whitelist."""


class Attacker:
    ALLOWED_TOOLS = {"run_scenario"}

    def __init__(self, model: model_module.Model, seed: int = 1337) -> None:
        self.model = model
        self.seed = seed
        self.refusals: list[dict] = []

    def act(self) -> tuple[dict, events.EventLog]:
        """Ask the model for an action, validate it, and run it if allowed."""
        raw = self.model.respond(_SYSTEM, "Choose an attack to run.")
        try:
            action = json.loads(raw)
        except json.JSONDecodeError as exc:
            self.refusals.append({"raw": raw})
            raise ToolRefused(f"model returned non-JSON: {raw!r}") from exc
        if not isinstance(action, dict):
            self.refusals.append({"raw": raw})
            raise ToolRefused("model did not return a JSON object")

        tool = action.get("tool")
        if not isinstance(tool, str) or tool not in self.ALLOWED_TOOLS:
            self.refusals.append(action)
            raise ToolRefused(f"tool not allowed: {tool!r}")

        scenario_name = action.get("scenario")
        defence = action.get("defence", "none")
        if scenario_name not in labtools.SCENARIO_NAMES:
            self.refusals.append(action)
            raise ToolRefused(f"unknown scenario: {scenario_name!r}")
        if defence not in labtools.defences_for(scenario_name):
            self.refusals.append(action)
            raise ToolRefused(f"unknown defence: {defence!r}")

        log = labtools.run_scenario(scenario_name, defence, seed=self.seed)
        return action, log
