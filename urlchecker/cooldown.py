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

    def daily_limit_reached(self) -> bool:
        self._roll_day()
        return self.daily_limit > 0 and self._count >= self.daily_limit

    def record(self, user_id: int) -> None:
        self._roll_day()
        self._last_use[user_id] = self._clock()
        self._count += 1

    def _roll_day(self) -> None:
        day = self._today()
        if day != self._day:
            self._day = day
            self._count = 0
