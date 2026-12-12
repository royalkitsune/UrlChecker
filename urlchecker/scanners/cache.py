"""Remember recent results so repeat scans of the same link don't use API quota."""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Callable

from .base import ScanResult, Scanner


class CachedScanner(Scanner):
    """Wraps another scanner and reuses its results for ``ttl`` seconds.

    A backend can shorten the time for one result by setting
    ``ScanResult.cache_seconds`` (Safe Browsing says how long a warning stays
    valid, and Google's rules forbid showing it after that). Errors are never
    cached, so a failed lookup is retried next time.
    """

    def __init__(
        self,
        inner: Scanner,
        ttl: float = 300.0,
        max_entries: int = 1000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.inner = inner
        self.name = inner.name
        self.ttl = ttl
        self.max_entries = max_entries
        self._clock = clock
        self._entries: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()

    async def scan(self, url: str) -> ScanResult:
        now = self._clock()
        hit = self._entries.get(url)
        if hit is not None:
            expires, result = hit
            if now < expires:
                return result
            del self._entries[url]

        result = await self.inner.scan(url)
        ttl = self.ttl if result.cache_seconds is None else min(self.ttl, result.cache_seconds)
        if ttl > 0:
            self._entries[url] = (now + ttl, result)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)  # drop the oldest entry
        return result

    async def close(self) -> None:
        await self.inner.close()
