"""A swappable model interface so the AI parts never bind to one provider.

Everything talks to a :class:`Model`. Tests use :class:`FakeModel` with a
scripted responder, so they cost nothing and are fully reproducible. A real
provider (Claude API, a local Ollama model, ...) can implement the same
``respond`` method; :class:`UnavailableModel` stands for "no real model has been
configured" and raises if anything tries to use it, so results are never
silently faked.
"""

from __future__ import annotations

from typing import Callable, Protocol, runtime_checkable


@runtime_checkable
class Model(Protocol):
    def respond(self, system: str, user: str) -> str:
        """Return the model's text response to a system + user prompt."""
        ...


class FakeModel:
    """A deterministic test model driven by a Python callable."""

    def __init__(self, responder: Callable[[str, str], str]) -> None:
        self._responder = responder

    def respond(self, system: str, user: str) -> str:
        return self._responder(system, user)


class UnavailableModel:
    """Placeholder for a real model that has not been configured.

    Calling it raises on purpose: if no live model was run, the project reports
    "not measured" rather than inventing numbers.
    """

    def respond(self, system: str, user: str) -> str:
        raise RuntimeError(
            "no real model configured; plug in a provider to use a live model"
        )
