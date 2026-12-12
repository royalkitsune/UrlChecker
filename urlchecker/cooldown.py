"""Per-user cooldowns and a daily cap, so friends can't burn through the API quota."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable


class RateLimiter:
    def __init__(
        self,
        cooldown_seconds: float,
        daily_limit: int,
        clock: Callable[[], float] = time.monotonic,
        today: Callable[[], str] = lambda: datetime.now(timezone.utc).date().isoformat(),
    ) -> None:
        self.cooldown_seconds = cooldown_seconds
        self.daily_limit = daily_limit
        self._clock = clock
        self._today = today
        self._last_use: dict[int, float] = {}
        self._day = today()
        self._count = 0

    def retry_after(self, user_id: int) -> float:
        """Seconds until ``user_id`` may scan again (0 when allowed now)."""
        last = self._last_use.get(user_id)
        if last is None:
            return 0.0
        return max(0.0, self.cooldown_seconds - (self._clock() - last))

    def daily_limit_reached(self, wanted: int = 1) -> bool:
        """True when ``wanted`` more scans would go over today's cap."""
        self._roll_day()
        return self.daily_limit > 0 and self._count + wanted > self.daily_limit

    def record(self, user_id: int, scans: int = 1) -> None:
        self._roll_day()
        self._last_use[user_id] = self._clock()
        self._count += scans

    def _roll_day(self) -> None:
        day = self._today()
        if day != self._day:
            self._day = day
            self._count = 0


class DailyCounter:
    """Counts uses of one limited resource per UTC day (urlscan.io's quotas reset at midnight UTC)."""

    def __init__(self, limit: int, today: Callable[[], str] = lambda: datetime.now(timezone.utc).date().isoformat()):
        self.limit = limit
        self._today = today
        self._day = today()
        self.count = 0

    def available(self) -> bool:
        """True when one more use fits today (a limit of 0 means no cap)."""
        self._roll_day()
        return self.limit <= 0 or self.count < self.limit

    def record(self) -> None:
        self._roll_day()
        self.count += 1

    def release(self) -> None:
        """Give back a use that turned out not to count."""
        self.count = max(0, self.count - 1)

    def _roll_day(self) -> None:
        day = self._today()
        if day != self._day:
            self._day = day
            self.count = 0
