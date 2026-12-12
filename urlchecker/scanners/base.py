"""The interface every scanning backend implements.

To add a backend, subclass ``Scanner``, return a ``ScanResult`` from ``scan``,
and add it to the list built in ``bot.py``. Set ``slow = True`` for a backend
that takes more than a few seconds.
"""

from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field


class Verdict(enum.Enum):
    SAFE = "safe"            # the backend checked and found nothing
    MALICIOUS = "malicious"  # the backend flagged the URL
    UNKNOWN = "unknown"      # the backend could not decide


@dataclass
class ScanResult:
    scanner: str
    url: str
    verdict: Verdict
    threats: list[str] = field(default_factory=list)
    details: str = ""
    report_url: str | None = None
    screenshot_url: str | None = None
    # How long this result may be reused; None means the cache's default.
    cache_seconds: float | None = None


class ScanError(Exception):
    """A backend failed in a way the user should hear about (quota, outage, bad key)."""


class Scanner(abc.ABC):
    name: str = "scanner"
    # A slow scanner (for example urlscan.io, which loads the page in a real browser)
    # runs after the fast ones, and only for links none of them flagged.
    slow: bool = False

    @abc.abstractmethod
    async def scan(self, url: str) -> ScanResult:
        """Check ``url`` and return a result, or raise ``ScanError``."""

    async def close(self) -> None:  # pragma: no cover - optional hook
        """Release any resources held by the backend."""
