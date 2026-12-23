"""A controlled clock for reproducible scenarios.

NTLM timestamps are Windows FILETIME values: 100-nanosecond ticks since
1601-01-01. Here the clock is driven by a scenario, not the wall clock, so a run
replays to the identical bytes. This is a lab device only: a real client stamps
the live time, and a predictable timestamp would weaken the protocol.
"""

from __future__ import annotations

# 100-ns intervals between 1601-01-01 and 1970-01-01 (Unix epoch).
_EPOCH_AS_FILETIME = 116444736000000000


class Clock:
    def __init__(self, start_seconds: int = 0) -> None:
        self._seconds = start_seconds

    def advance(self, seconds: int) -> None:
        self._seconds += seconds

    def seconds(self) -> int:
        """Current logical time in whole seconds (used for ticket expiry)."""
        return self._seconds

    def now(self) -> bytes:
        """Return the current time as an 8-byte little-endian FILETIME."""
        filetime = _EPOCH_AS_FILETIME + self._seconds * 10_000_000
        return filetime.to_bytes(8, "little")
