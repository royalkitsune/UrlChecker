"""The /scan slash command."""

# No `from __future__ import annotations` here: py-cord reads the Option
# annotations at runtime to build the slash command.

import asyncio
import logging

import discord
from discord.ext import commands

from .cooldown import RateLimiter
from .embeds import build_embed
from .scanners import ScanError, ScanResult, Scanner
from .url_utils import InvalidURL, normalize_url

log = logging.getLogger(__name__)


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
    def __init__(self, bot: discord.Bot, scanners: list[Scanner], limiter: RateLimiter):
        self.bot = bot
        self.scanners = scanners
        self.limiter = limiter

    @discord.slash_command(name="scan", description="Check a link against known phishing and malware lists")
    async def scan(
        self,
        ctx: discord.ApplicationContext,
        url: discord.Option(str, description="The link to check", max_length=2048),
        private: discord.Option(bool, description="Only show the result to you", default=False),
    ):
        try:
            clean = normalize_url(url)
        except InvalidURL as exc:
            await ctx.respond(f"⚠️ {exc}", ephemeral=True)
            return

        wait = self.limiter.retry_after(ctx.author.id)
        if wait > 0:
            await ctx.respond(f"⏳ Slow down a little. You can scan again in {wait:.0f}s.", ephemeral=True)
            return
        if self.limiter.daily_limit_reached():
            await ctx.respond("⏳ The bot has hit its scan limit for today. Try again tomorrow.", ephemeral=True)
            return

        self.limiter.record(ctx.author.id)
        await ctx.defer(ephemeral=private)
        results, errors = await run_scanners(self.scanners, clean)
        try:
            await ctx.followup.send(embed=build_embed(clean, results, errors), ephemeral=private)
        except discord.HTTPException:
            # Without this the user is left looking at "thinking..." forever.
            log.exception("Couldn't send the scan result")
            await ctx.followup.send("⚠️ Something went wrong showing the result. Please try again.", ephemeral=True)

    def cog_unload(self):
        for scanner in self.scanners:
            self.bot.loop.create_task(scanner.close())
