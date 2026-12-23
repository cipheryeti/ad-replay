"""A structured event log and a first-difference comparator.

Every step of a scenario is recorded as an :class:`Event` with a stable ``step``
key, an ``actor``, a human ``summary``, an ``outcome`` and optional ``detail``.
Because the log is ordered and keyed, two runs can be aligned step by step and
the *first* place they diverge pinpointed — which is the whole idea of the
replay: change one defence, and the first differing event tells you where and
why the outcome changed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator


ATTACKER_HOST = "WS-GUEST"

# What the lab's defender knows about its own network.
USUAL_HOST = {"Administrator": "WS-ADMIN", "alice": "WS-ALICE", "bob": "WS-BOB"}


@dataclass
class Event:
    number: int
    step: str
    actor: str
    summary: str
    outcome: str = "ok"
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Difference:
    number: int
    step: str
    a_outcome: str | None
    b_outcome: str | None
    a_summary: str | None
    b_summary: str | None


class EventLog:
    def __init__(self) -> None:
        self._events: list[Event] = []

    def add(
        self,
        step: str,
        actor: str,
        summary: str,
        outcome: str = "ok",
        detail: dict[str, Any] | None = None,
    ) -> Event:
        event = Event(
            number=len(self._events) + 1,
            step=step,
            actor=actor,
            summary=summary,
            outcome=outcome,
            detail=detail or {},
        )
        self._events.append(event)
        return event

    def __iter__(self) -> Iterator[Event]:
        return iter(self._events)

    def __getitem__(self, index: int) -> Event:
        return self._events[index]

    def __len__(self) -> int:
        return len(self._events)

    def to_list(self) -> list[dict[str, Any]]:
        return [
            {
                "number": e.number,
                "step": e.step,
                "actor": e.actor,
                "summary": e.summary,
                "outcome": e.outcome,
                "detail": e.detail,
            }
            for e in self._events
        ]


def defender_view(log: EventLog) -> list[Event]:
    """Only what a defender could observe.

    Attacker-side steps, descriptive summaries and reasons are removed: they name
    the attack, so leaving them in would turn detection into reading.
    """
    shown = ("account", "host", "service")
    return [
        Event(e.number, e.step, e.actor, "", e.outcome,
              {k: e.detail[k] for k in shown if k in e.detail})
        for e in log
        if e.actor != "attacker"
    ]


def first_difference(a: EventLog, b: EventLog) -> Difference | None:
    """Return the first event where two logs differ, or None if identical.

    Two aligned events are "the same" when their ``step`` and ``outcome`` match.
    A log that ends early counts as differing at the first missing position.
    """
    for i in range(max(len(a), len(b))):
        ea = a[i] if i < len(a) else None
        eb = b[i] if i < len(b) else None
        same = (
            ea is not None
            and eb is not None
            and ea.step == eb.step
            and ea.outcome == eb.outcome
        )
        if not same:
            return Difference(
                number=i + 1,
                step=(ea.step if ea else eb.step) if (ea or eb) else "",
                a_outcome=ea.outcome if ea else None,
                b_outcome=eb.outcome if eb else None,
                a_summary=ea.summary if ea else None,
                b_summary=eb.summary if eb else None,
            )
    return None
