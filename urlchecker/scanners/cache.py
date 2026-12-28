"""Remembers recent results so that repeat scans of the same link don't use API quota."""

from __future__ import annotations

import asyncio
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

    Two scans of the same link at the same time share one backend call, so a
    slow backend such as urlscan.io isn't asked twice while the first is running.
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
        self.slow = inner.slow
        self.ttl = ttl
        self.max_entries = max_entries
        self._clock = clock
        self._entries: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()
        self._inflight: dict[str, asyncio.Future[ScanResult]] = {}

    async def scan(self, url: str) -> ScanResult:
        hit = self._entries.get(url)
        if hit is not None:
            expires, result = hit
            if self._clock() < expires:
                return result
            del self._entries[url]

        task = self._inflight.get(url)
        if task is None:
            task = asyncio.ensure_future(self._fetch(url))
            self._inflight[url] = task
            task.add_done_callback(lambda t: self._finished(url, t))
        # shield: if one caller gives up waiting, the shared scan keeps going for the others.
        return await asyncio.shield(task)

    def _finished(self, url: str, task: asyncio.Future) -> None:
        self._inflight.pop(url, None)
        if not task.cancelled():
            task.exception()  # mark it read, so a scan nobody waited for doesn't log a warning

    async def _fetch(self, url: str) -> ScanResult:
        result = await self.inner.scan(url)
        ttl = self.ttl if result.cache_seconds is None else min(self.ttl, result.cache_seconds)
        if ttl > 0:
            self._entries[url] = (self._clock() + ttl, result)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)  # drop the oldest entry
        return result

    async def close(self) -> None:
        await self.inner.close()
