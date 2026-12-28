"""urlscan.io: loads the page in a real browser and reports what it finds.

Unlike Safe Browsing, this is a live scan, so it can catch a brand-new phishing
page. It is slow (a scan takes about 10 to 60 seconds) and the free account has
small quotas, so the bot only sends links that Safe Browsing didn't flag.

API docs: https://docs.urlscan.io/apis/urlscan-openapi/scanning
Only successful (HTTP 200) requests count against urlscan's quotas, so polling
a result that isn't ready yet (HTTP 404) is free.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Awaitable, Callable
from urllib.parse import urlsplit

import aiohttp
import discord

from ..cooldown import DailyCounter
from .base import HttpScanner, ScanError, ScanResult, Verdict

log = logging.getLogger(__name__)

SUBMIT_ENDPOINT = "https://urlscan.io/api/v1/scan"
RESULT_ENDPOINT = "https://urlscan.io/api/v1/result/{uuid}/"
SEARCH_ENDPOINT = "https://urlscan.io/api/v1/search"
REPORT_URL = "https://urlscan.io/result/{uuid}/"
USER_AGENT = "UrlCheckerBot/1.1 (+https://github.com/royalkitsune/UrlChecker)"
TAG = "urlchecker-bot"
VISIBILITIES = ("private", "unlisted", "public")

# urlscan scores a page from -100 (legitimate) to 100 (malicious). The bot follows urlscan's overall
# "malicious" verdict. Only if that verdict is missing does a score above this value, or any category
# such as "phishing", count as flagged.
FLAG_SCORE = 0

REUSED = "Reused a scan from the last {window} that flagged this link."
REUSE_CANDIDATES = 3  # most recent scans of the link to check for a flagged one

LIMIT_REACHED = "Live scan limit reached for today. Try again tomorrow."


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _clean(text: str, limit: int = 100) -> str:
    """Make text from a scanned page safe to show: no markdown links, no mentions, short."""
    text = " ".join(str(text).split())
    if len(text) > limit:
        text = text[:limit] + "…"
    text = re.sub(r"(?i)http", "hxxp", text)  # page text can't become a clickable link
    text = discord.utils.escape_markdown(text).replace("]", "\\]")
    return discord.utils.escape_mentions(text)


def _window(hours: float) -> str:
    """24 -> "24 hours", 1 -> "hour", 0.25 -> "15 minutes"."""
    if hours < 1:
        minutes = max(1, round(hours * 60))
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return "hour" if hours == 1 else f"{hours:g} hours"


def _reset_after(resp: aiohttp.ClientResponse) -> float:
    """Seconds until urlscan's rate limit resets, from its X-Rate-Limit-Reset-After header."""
    try:
        return max(float(resp.headers.get("X-Rate-Limit-Reset-After", "60")), 1.0)
    except ValueError:
        return 60.0


def _capitalize(text: str) -> str:
    return text[:1].upper() + text[1:]


def _hosting_company(asnname: str) -> str:
    """"GOOGLE-CLOUD-PLATFORM - Google LLC, US" -> "Google LLC"."""
    name = asnname.split(" - ", 1)[-1]
    name, _, country = name.rpartition(", ")
    return name if name and len(country) == 2 else asnname


def parse_result(url: str, uuid: str, data: dict) -> ScanResult:
    """Converts a urlscan.io result to a ``ScanResult``. Only a flagged result can be cached."""
    verdicts = data.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    mine = verdicts.get("urlscan") or {}
    # verdicts.overall is urlscan's combined decision. verdicts.engines holds a machine-learning
    # score that can flag harmless pages on its own (it gave 74/100 to a plain Replit app whose
    # overall verdict was clean), so the bot doesn't use it.
    categories = overall.get("categories") or mine.get("categories") or []
    if "malicious" in overall:
        flagged = bool(overall["malicious"])
    else:
        flagged = bool(mine.get("malicious") or categories or (mine.get("score") or 0) > FLAG_SCORE)
    brands = []
    for brand in overall.get("brands") or mine.get("brands") or []:
        name = (brand.get("name") or brand.get("key")) if isinstance(brand, dict) else brand
        if name and name not in brands:
            brands.append(str(name))

    page = data.get("page") or {}
    details = data.get("data") or {}
    lines = [
        "urlscan.io flagged this page as suspicious." if flagged
        else "A live scan of the page found nothing suspicious."
    ]
    if brands:
        lines.append(f"Looks like a {_clean(', '.join(brands[:3]))} page.")
    if "password" in (details.get("inputTypes") or []):
        lines.append("⚠️ The page asks for a password.")
    hops = len(details.get("redirects") or [])
    final_host = (page.get("domain") or _host(page.get("url") or "")).lower()
    if final_host and final_host != _host(url):
        shown = final_host if len(final_host) <= 80 else final_host[:80] + "…"
        via = f" after {hops} redirect{'s' if hops != 1 else ''}" if hops else ""
        lines.append(f"Ended up at `{shown.replace('.', '[.]').replace('`', '')}`{via}.")
    if page.get("title"):
        lines.append(f"Title: {_clean(page['title'])}")
    where = []
    if page.get("asnname"):
        where.append(f"by {_clean(_hosting_company(str(page['asnname'])), 60)}")
    if page.get("country"):
        where.append(f"in {_clean(page['country'], 10)}")
    if where:
        lines.append("Hosted " + " ".join(where) + ".")
    if page.get("status") and str(page["status"]) != "200":
        lines.append(f"The page answered with HTTP {_clean(page['status'], 10)}.")

    return ScanResult(
        scanner=UrlscanScanner.name,
        url=url,
        verdict=Verdict.MALICIOUS if flagged else Verdict.SAFE,
        threats=[_capitalize(_clean(c, 40)) for c in categories[:5]] if flagged else [],
        details="\n".join(lines),
        report_url=REPORT_URL.format(uuid=uuid),
        # A clean verdict isn't kept: the page can be swapped for phishing after the scan.
        cache_seconds=None if flagged else 0,
    )


class _AcceptedError(ScanError):
    """urlscan.io accepted the request (HTTP 200) but the reply was unusable."""


class UrlscanScanner(HttpScanner):
    """Checks a link with a live urlscan.io scan, or reuses a recent scan that flagged it."""
    name = "urlscan.io"
    slow = True

    def __init__(
        self,
        api_key: str,
        visibility: str = "unlisted",
        budget: DailyCounter | None = None,
        first_wait: float = 10.0,
        poll_interval: float = 5.0,
        timeout: float = 90.0,
        max_concurrent: int = 2,
        reuse_hours: float = 24.0,
        session: aiohttp.ClientSession | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(15.0, session)
        if visibility not in VISIBILITIES:
            raise ValueError(f"visibility must be one of {', '.join(VISIBILITIES)}")
        self._headers = {"API-Key": api_key, "User-Agent": USER_AGENT}
        self.visibility = visibility
        self.budget = budget
        self.first_wait = first_wait
        self.poll_interval = poll_interval
        self.timeout = timeout
        self.reuse_hours = reuse_hours
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._sleep = sleep
        self._clock = clock
        self._paused_until = 0.0  # set after a 429, from urlscan's X-Rate-Limit-Reset-After

    async def scan(self, url: str) -> ScanResult:
        # The whole scan (reuse check, submit and polling) fits in ``timeout`` seconds.
        deadline = self._clock() + self.timeout
        try:
            reused = await self._reuse(url, deadline)
            if reused is not None:
                return reused
            submitted = await self._submit(url)
            if isinstance(submitted, ScanResult):
                return submitted
            return await self._poll(url, submitted, deadline)
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ScanError("Couldn't reach urlscan.io right now. Try again in a moment.") from exc
        except (ValueError, AttributeError) as exc:  # a garbled reply, e.g. during an outage
            raise ScanError("urlscan.io sent an unexpected reply. Try again later.") from exc

    async def _reuse(self, url: str, deadline: float) -> ScanResult | None:
        """Returns a recent scan of exactly this link that flagged it, if there is one.

        Only a flagged result is reused. A "clean" result can't be trusted later: someone can
        get a page scanned while it looks harmless (through this bot or on the website), then
        swap in a phishing page. So clean links always get a fresh scan, and reuse saves quota
        and time on links that are already known to be bad. Reuse is skipped when the daily scan
        budget is used up. Any problem here only means a fresh scan, so it never blocks the user.
        """
        if self.reuse_hours <= 0 or self._clock() < self._paused_until:
            return None
        if self.budget is not None and not self.budget.available():
            return None
        # Stop looking when too little time is left to submit and poll a fresh scan.
        stop_at = deadline - (self.first_wait + self.poll_interval)
        minutes = max(1, round(self.reuse_hours * 60))
        escaped = url.replace("\\", "\\\\").replace('"', '\\"')
        query = f'task.url.keyword:"{escaped}" AND date:>now-{minutes}m'
        session = await self._get_session()
        try:
            params = {"q": query, "size": str(REUSE_CANDIDATES)}
            if self._clock() >= stop_at:
                return None
            async with session.get(SEARCH_ENDPOINT, headers=self._headers, params=params) as resp:
                if resp.status == 429:
                    log.info("urlscan.io reuse lookup rate-limited; scanning fresh")
                    return None
                if resp.status != 200:
                    log.info("urlscan.io search returned HTTP %s; scanning fresh", resp.status)
                    return None
                hits = (await resp.json()).get("results") or []
            for hit in hits[:REUSE_CANDIDATES]:
                uuid = (hit.get("task") or {}).get("uuid") or hit.get("_id")
                if not uuid:
                    continue
                if self._clock() >= stop_at:
                    return None
                async with session.get(RESULT_ENDPOINT.format(uuid=uuid), headers=self._headers) as resp:
                    if resp.status == 429:
                        log.info("urlscan.io reuse lookup rate-limited; scanning fresh")
                        return None
                    if resp.status != 200:
                        continue
                    result = parse_result(url, uuid, await resp.json())
                if result.verdict is Verdict.MALICIOUS:
                    result.details += "\n" + REUSED.format(window=_window(self.reuse_hours))
                    return result
        except (aiohttp.ClientError, TimeoutError, ValueError, AttributeError) as exc:
            log.info("urlscan.io search failed (%r); scanning fresh", exc)
        return None

    async def _submit(self, url: str) -> str | ScanResult:
        """Starts a scan. Returns its ID, or a final result if urlscan refuses the link."""
        async with self._semaphore:
            if self._clock() < self._paused_until:
                raise ScanError("Live scan limit reached. Try again later.")
            if self.budget is not None and not self.budget.available():
                raise ScanError(LIMIT_REACHED)
            # Take the slot before sending, so two scans at once can't both squeeze past the cap.
            # It's given back below unless urlscan accepted the scan (only accepted scans use quota).
            day = self.budget.record() if self.budget is not None else None
            try:
                submitted = await self._post(url)
            except _AcceptedError:
                raise  # urlscan answered 200, so the scan may have used quota: keep the slot
            except ScanError:
                if self.budget is not None:
                    self.budget.release(day)
                raise
            # A refused link (HTTP 400) didn't use quota. On a cancel or network error the scan
            # may already have been accepted, so the slot stays counted to be safe.
            if self.budget is not None and not isinstance(submitted, str):
                self.budget.release(day)
            return submitted

    async def _post(self, url: str) -> str | ScanResult:
        session = await self._get_session()
        body = {"url": url, "visibility": self.visibility, "tags": [TAG]}
        async with session.post(SUBMIT_ENDPOINT, headers=self._headers, json=body) as resp:
            if resp.status == 200:
                data = await resp.json()
                uuid = data.get("uuid")
                if not uuid:
                    raise _AcceptedError("urlscan.io sent an unexpected reply. Try again later.")
                return uuid
            if resp.status == 400:
                message = await self._message(resp)
                if "dns" in message.lower() or "resolve" in message.lower():
                    details = "The live scan couldn't reach this site (the domain doesn't resolve)."
                else:
                    details = "urlscan.io won't scan this link."
                return ScanResult(self.name, url, Verdict.UNKNOWN, details=details, cache_seconds=300)
            if resp.status in (401, 403):
                log.warning("urlscan.io rejected the API key (HTTP %s). Check URLSCAN_API_KEY.", resp.status)
                raise ScanError("The live scanner isn't set up right.")
            if resp.status == 429:
                self._pause(resp)
                raise ScanError("Live scan limit reached. Try again later.")
            raise ScanError(f"urlscan.io returned an error (HTTP {resp.status}). Try again later.")

    async def _poll(self, url: str, uuid: str, deadline: float) -> ScanResult:
        session = await self._get_session()
        if self._clock() + self.first_wait > deadline:
            return self._taking_a_while(url, uuid)
        await self._sleep(self.first_wait)
        while True:
            wait = self.poll_interval
            try:
                async with session.get(RESULT_ENDPOINT.format(uuid=uuid), headers=self._headers) as resp:
                    if resp.status == 200:
                        try:
                            data = await resp.json()
                        except (aiohttp.ContentTypeError, ValueError) as exc:
                            raise ScanError("urlscan.io sent an unexpected reply. Try again later.") from exc
                        return parse_result(url, uuid, data)
                    if resp.status == 410:
                        raise ScanError("The scan was removed.")
                    if resp.status >= 500:  # a passing server hiccup: the scan still exists
                        log.info("urlscan.io result check got HTTP %s; trying again", resp.status)
                    elif resp.status not in (404, 429):
                        raise ScanError(f"urlscan.io returned an error (HTTP {resp.status}). Try again later.")
                    if resp.status == 429:  # the result-fetch limit: wait for its reset, don't hammer it
                        wait = max(wait, _reset_after(resp))
            except (aiohttp.ClientError, TimeoutError) as exc:
                # The scan exists and used quota, so keep trying; the user still gets the report link.
                log.info("urlscan.io result check failed (%r); trying again", exc)
            if self._clock() + wait > deadline:
                return self._taking_a_while(url, uuid)
            await self._sleep(wait)

    def _taking_a_while(self, url: str, uuid: str) -> ScanResult:
        return ScanResult(
            self.name,
            url,
            Verdict.UNKNOWN,
            details="The live scan is taking a while. Check the full report in a minute.",
            report_url=REPORT_URL.format(uuid=uuid),
            cache_seconds=0,
        )

    def _pause(self, resp: aiohttp.ClientResponse) -> None:
        self._paused_until = self._clock() + _reset_after(resp)

    @staticmethod
    async def _message(resp: aiohttp.ClientResponse) -> str:
        try:
            data = await resp.json(content_type=None)
            return str(data.get("message") or data.get("description") or "")
        except (ValueError, aiohttp.ClientError):
            return ""
