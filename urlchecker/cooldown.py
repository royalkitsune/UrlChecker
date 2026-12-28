"""Per-user cooldowns and a daily cap, so friends can't burn through the API quota."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable


def _utc_today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


class DailyCounter:
    """Counts uses of one limited resource per UTC day (urlscan.io's quotas also reset at midnight UTC)."""

    def __init__(self, limit: int, today: Callable[[], str] = _utc_today):
        self.limit = limit
        self._today = today
        self._day = today()
        self.count = 0

    def available(self, wanted: int = 1) -> bool:
        """Checks whether ``wanted`` more uses fit today. A limit of 0 means no cap."""
        self._roll_day()
        return self.limit <= 0 or self.count + wanted <= self.limit

    def record(self, uses: int = 1) -> str:
        """Counts ``uses`` against today and returns the day they were counted on."""
        self._roll_day()
        self.count += uses
        return self._day

    def release(self, day: str, uses: int = 1) -> None:
        """Gives back uses recorded on ``day`` that turned out not to count."""
        self._roll_day()
        if day == self._day:  # after midnight the old day's uses are already gone
            self.count = max(0, self.count - uses)

    def _roll_day(self) -> None:
        day = self._today()
        if day != self._day:
            self._day = day
            self.count = 0


class RateLimiter:
    """Applies a cooldown to each user and a daily cap that all users share."""
    def __init__(
        self,
        cooldown_seconds: float,
        daily_limit: int,
        clock: Callable[[], float] = time.monotonic,
        today: Callable[[], str] = _utc_today,
    ) -> None:
        self.cooldown_seconds = cooldown_seconds
        self.daily = DailyCounter(daily_limit, today)
        self._clock = clock
        self._last_use: dict[int, float] = {}

    def retry_after(self, user_id: int) -> float:
        """Gets the seconds until ``user_id`` can scan again, or 0 if they can scan now."""
        last = self._last_use.get(user_id)
        if last is None:
            return 0.0
        return max(0.0, self.cooldown_seconds - (self._clock() - last))

    def daily_limit_reached(self, wanted: int = 1) -> bool:
        """Checks whether ``wanted`` more scans would go over today's cap."""
        return not self.daily.available(wanted)

    def record(self, user_id: int, scans: int = 1) -> None:
        """Starts the user's cooldown and counts ``scans`` against today's cap."""
        self._last_use[user_id] = self._clock()
        self.daily.record(scans)
