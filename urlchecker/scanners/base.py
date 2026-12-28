"""The interface every scanning backend implements.

To add a backend, subclass ``Scanner``, return a ``ScanResult`` from ``scan``,
and add it to the list built in ``bot.py``. Set ``slow = True`` for a backend
that takes more than a few seconds.
"""

from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field

import aiohttp


class Verdict(enum.Enum):
    """The outcome of a scan."""
    SAFE = "safe"            # the backend checked and found nothing
    MALICIOUS = "malicious"  # the backend flagged the URL
    UNKNOWN = "unknown"      # the backend could not decide


@dataclass
class ScanResult:
    """Holds one scanner's answer for one URL."""
    scanner: str
    url: str
    verdict: Verdict
    threats: list[str] = field(default_factory=list)
    details: str = ""
    report_url: str | None = None
    # How long this result may be reused; None means the cache's default.
    cache_seconds: float | None = None


class ScanError(Exception):
    """A backend failed in a way the user should hear about (quota, outage, bad key)."""


class Scanner(abc.ABC):
    """Base class for scanning backends."""
    name: str = "scanner"
    # A slow scanner (for example urlscan.io, which loads the page in a real browser)
    # runs after the fast ones, and only for links none of them flagged.
    slow: bool = False

    @abc.abstractmethod
    async def scan(self, url: str) -> ScanResult:
        """Checks ``url`` and returns a result, or raises ``ScanError``."""

    async def close(self) -> None:  # pragma: no cover - optional hook
        """Releases any resources that the backend holds."""


class HttpScanner(Scanner):
    """A scanner that calls a web API through one reused aiohttp session."""

    def __init__(self, timeout: float, session: aiohttp.ClientSession | None = None) -> None:
        self._session = session
        self._owns_session = session is None
        self._timeout = aiohttp.ClientTimeout(total=timeout)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # trust_env honours HTTPS_PROXY and similar settings, like curl and requests do.
            self._session = aiohttp.ClientSession(timeout=self._timeout, trust_env=True)
            self._owns_session = True
        return self._session

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
