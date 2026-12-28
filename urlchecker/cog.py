"""The /scan slash command and the "Scan links" right-click command."""

# No `from __future__ import annotations` here: py-cord reads the Option
# annotations at runtime to build the slash command.

import asyncio
import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import discord
from discord.ext import commands

from .cooldown import RateLimiter
from .embeds import build_embed, fit_to_message
from .expand import Expander, Expansion
from .lookalike import LookalikeReport, check_host
from .scanners import ScanError, ScanResult, Scanner, Verdict
from .url_utils import InvalidURL, extract_urls, normalize_url

log = logging.getLogger(__name__)

# Most links checked from one message. Each becomes an embed, and Discord caps a
# message at 10 embeds and 6,000 characters in total.
MAX_LINKS_PER_MESSAGE = 5

# How long the bot waits for each link's slow scanners (urlscan.io) before giving up. This value is
# only the default: bot.py passes the urlscan.io time limit (90 s by default) plus one minute, so the
# scanner's own "taking a while" answer, with its report link, normally wins.
SLOW_TIMEOUT = 150.0

SCANNING = "⏳ Scanning the live page... (usually under a minute)"


async def run_scanners(scanners: list[Scanner], url: str) -> tuple[list[ScanResult], list[str]]:
    """Run every backend concurrently; one failing backend doesn't sink the others."""
    outcomes = await asyncio.gather(*(s.scan(url) for s in scanners), return_exceptions=True)
    results: list[ScanResult] = []
    errors: list[str] = []
    for scanner, outcome in zip(scanners, outcomes):
        if isinstance(outcome, ScanResult):
            results.append(outcome)
        elif isinstance(outcome, ScanError):
            log.warning("%s failed: %s", scanner.name, outcome)
            errors.append(f"{scanner.name}: {outcome}")
        else:
            log.error("%s crashed: %r", scanner.name, outcome)
            errors.append(f"{scanner.name}: something went wrong.")
    return results, errors


class ScanCog(commands.Cog):
    """Provides the /scan command and the "Scan links" message command."""

    def __init__(
        self,
        bot: discord.Bot,
        scanners: list[Scanner],
        limiter: RateLimiter,
        slow_timeout: float = SLOW_TIMEOUT,
        expander: Expander | None = None,
    ):
        self.bot = bot
        self.scanners = scanners
        self.fast = [s for s in scanners if not s.slow]
        self.slow = [s for s in scanners if s.slow]
        self.limiter = limiter
        self.slow_timeout = slow_timeout
        self.expander = expander  # None: short links are scanned as they are

    @discord.slash_command(name="scan", description="Check a link against phishing/malware lists and, if enabled, a urlscan.io live scan")
    async def scan(
        self,
        ctx: discord.ApplicationContext,
        url: discord.Option(str, description="The link to check", max_length=2048),
        private: discord.Option(bool, description="Only show the result to you", default=False),
    ):
        """Checks the link that the user typed and replies with the result."""
        try:
            clean = normalize_url(url)
        except InvalidURL as exc:
            await ctx.respond(f"⚠️ {exc}", ephemeral=True)
            return
        await self._scan_and_reply(ctx, [clean], private)

    @discord.message_command(name="Scan links")
    async def scan_message(self, ctx: discord.ApplicationContext, message: discord.Message):
        """Checks the links in a message and shows the result only to the person who asked."""
        # Message commands receive the message's text even without the privileged
        # message-content intent, so the bot never reads chat on its own.
        urls = extract_urls(message.content, MAX_LINKS_PER_MESSAGE)
        if not urls:
            await ctx.respond("⚠️ I couldn't find any http:// or https:// links in that message.", ephemeral=True)
            return
        # Only the person who asked sees the result, so a right-click never posts in the channel.
        await self._scan_and_reply(ctx, urls, private=True)

    async def _scan_and_reply(self, ctx: discord.ApplicationContext, urls: list[str], private: bool) -> None:
        wait = self.limiter.retry_after(ctx.author.id)
        if wait > 0:
            await ctx.respond(f"⏳ Slow down a little. You can scan again in {wait:.0f}s.", ephemeral=True)
            return
        if self.limiter.daily_limit_reached(len(urls)):
            await ctx.respond("⏳ The bot has hit its scan limit for today. Try again tomorrow.", ephemeral=True)
            return

        self.limiter.record(ctx.author.id, len(urls))
        await ctx.defer(ephemeral=private)

        # Step 1: find where short links (such as bit.ly) really lead, so the threat scanners check
        # the destination instead of the short link. A normal link maps to itself.
        expansions = await asyncio.gather(*(self._expand(u) for u in urls))
        targets = {u: e.final for u, e in zip(urls, expansions)}

        # Step 2: the fast scanners (Safe Browsing) answer in about a second. Each distinct
        # destination is scanned once, however many links lead to it.
        unique = list(dict.fromkeys(targets.values()))
        fast = dict(zip(unique, await asyncio.gather(*(run_scanners(self.fast, t) for t in unique))))
        # Safe Browsing also lists individual short links, so check the short link (and any
        # shortener in between) too. Only a hit is shown; the destination's result is the answer.
        short = {u: [u, *e.hops[:-1]] for u, e in zip(urls, expansions) if e.expanded}
        short_hits = await asyncio.gather(*(self._flagged_short_links(links) for links in short.values()))
        short_hits = dict(zip(short, short_hits))
        reports = {}
        for u, e in zip(urls, expansions):
            results, errors = fast[e.final]
            reports[u] = Report(
                list(results) + short_hits.get(u, []), list(errors), fast_error=bool(errors), expansion=e,
                lookalike=check_host(urlsplit(e.final).hostname),
            )

        # Step 3: a link that a fast scanner flagged is done. Only the rest go to the slow,
        # quota-limited scanners, so a known-bad link never spends urlscan quota.
        pending = []
        for url, report in reports.items():
            flagged_by = [r.scanner for r in report.results if r.verdict is Verdict.MALICIOUS]
            if flagged_by:
                skipped = f"Live scan skipped: already flagged by {', '.join(flagged_by)}."
                report.notes += [(s.name, skipped) for s in self.slow]
            elif self.slow:
                report.pending = True
                pending.append(url)

        message = await self._send(ctx, self._embeds(reports), private)
        if not pending or message is None:
            return

        # Step 4: run the slow scanners, then edit the same message once.
        # Each link gets its own time limit, so one slow site doesn't hide the others' results.
        # Links that lead to the same place share one live scan, so quota isn't spent twice.
        slow_targets = list(dict.fromkeys(targets[u] for u in pending))
        slow_by_target = dict(zip(slow_targets, await asyncio.gather(*(self._run_slow(t) for t in slow_targets))))
        for url in pending:
            results, errors = slow_by_target[targets[url]]
            report = reports[url]
            report.pending = False
            report.results += results
            report.errors += errors
        try:
            await message.edit(embeds=self._embeds(reports))
        except discord.HTTPException:
            log.exception("Couldn't update the scan result with the live scan")
            # Don't leave "Scanning..." showing forever: swap it for a short problem line.
            slow_names = {s.name for s in self.slow}
            for report in reports.values():
                if any(r.scanner in slow_names for r in report.results):
                    # Keep a shortened form of each live result that has a report link.
                    report.results = [
                        ScanResult(
                            r.scanner, r.url, r.verdict, r.threats,
                            "Flagged by the live scan." if r.verdict is Verdict.MALICIOUS else r.details.split("\n")[0],
                            r.report_url,
                        ) if r.scanner in slow_names else r
                        for r in report.results
                        if r.scanner not in slow_names or r.report_url
                    ]
                    report.errors.append("Couldn't show the live scan result. Please try again.")
            try:
                await message.edit(embeds=self._embeds(reports))
            except discord.HTTPException:
                log.exception("Couldn't replace the scanning placeholder")

    async def _flagged_short_links(self, links: list[str]) -> list[ScanResult]:
        outcomes = await asyncio.gather(*(run_scanners(self.fast, link) for link in links))
        return [
            ScanResult(
                f"{r.scanner} (short link)", r.url, r.verdict, r.threats,
                "The short link itself is on the list.", r.report_url,
            )
            for results, _ in outcomes
            for r in results
            if r.verdict is Verdict.MALICIOUS
        ]

    async def _expand(self, url: str) -> Expansion:
        if self.expander is None:
            return Expansion(url, url)
        try:
            return await self.expander.expand(url)
        except Exception:  # never let expansion stop the scan
            log.exception("Expanding %s crashed", url)
            return Expansion(url, url, problem="something went wrong following it")

    async def _run_slow(self, url: str) -> tuple[list[ScanResult], list[str]]:
        try:
            return await asyncio.wait_for(run_scanners(self.slow, url), self.slow_timeout)
        except TimeoutError:
            return [], [f"{s.name}: the live scan took too long." for s in self.slow]

    def _embeds(self, reports: dict[str, "Report"]) -> list[discord.Embed]:
        slow_names = {s.name for s in self.slow}
        answered = (Verdict.SAFE, Verdict.MALICIOUS)
        return fit_to_message([
            # The footer only mentions a live scan for links that actually got one.
            build_embed(
                u,
                r.results,
                r.errors,
                r.notes + ([(s.name, SCANNING) for s in self.slow] if r.pending else []),
                # Only when a live scan actually judged the page, not when it was refused or slow.
                live_scan=not r.fast_error and any(x.scanner in slow_names and x.verdict in answered for x in r.results),
                incomplete=r.fast_error,
                expansion=r.expansion,
                lookalike=r.lookalike,
            )
            for u, r in reports.items()
        ])

    async def _send(self, ctx: discord.ApplicationContext, embeds: list[discord.Embed], private: bool):
        try:
            return await ctx.followup.send(embeds=embeds, ephemeral=private, wait=True)
        except discord.HTTPException:
            # Without this the user is left looking at "thinking..." forever.
            log.exception("Couldn't send the scan result")
            await ctx.followup.send("⚠️ Something went wrong showing the result. Please try again.", ephemeral=True)
            return None

    def cog_unload(self):
        """Closes the HTTP sessions of the scanners and the expander."""
        for scanner in self.scanners:
            self.bot.loop.create_task(scanner.close())
        if self.expander is not None:
            self.bot.loop.create_task(self.expander.close())


@dataclass
class Report:
    """Everything known about one link so far."""

    results: list[ScanResult]
    errors: list[str]
    notes: list[tuple[str, str]] = field(default_factory=list)
    pending: bool = False  # waiting for the slow scanners
    fast_error: bool = False  # a fast scanner (Safe Browsing) failed
    expansion: Expansion | None = None  # where a short link leads
    lookalike: LookalikeReport | None = None  # signs the address imitates a known site
