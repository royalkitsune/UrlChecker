"""The /scan slash command and the "Scan links" right-click command."""

# No `from __future__ import annotations` here: py-cord reads the Option
# annotations at runtime to build the slash command.

import asyncio
import logging

import discord
from discord.ext import commands

from .cooldown import RateLimiter
from .embeds import build_embed
from .scanners import ScanError, ScanResult, Scanner
from .url_utils import InvalidURL, extract_urls, normalize_url

log = logging.getLogger(__name__)

# Most links checked from one message. Each becomes an embed, and Discord caps a
# message at 10 embeds and 6,000 characters in total.
MAX_LINKS_PER_MESSAGE = 5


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
        await self._scan_and_reply(ctx, [clean], private)

    @discord.message_command(name="Scan links")
    async def scan_message(self, ctx: discord.ApplicationContext, message: discord.Message):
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
        outcomes = await asyncio.gather(*(run_scanners(self.scanners, u) for u in urls))
        embeds = [build_embed(u, results, errors) for u, (results, errors) in zip(urls, outcomes)]
        try:
            await ctx.followup.send(embeds=embeds, ephemeral=private)
        except discord.HTTPException:
            # Without this the user is left looking at "thinking..." forever.
            log.exception("Couldn't send the scan result")
            await ctx.followup.send("⚠️ Something went wrong showing the result. Please try again.", ephemeral=True)

    def cog_unload(self):
        for scanner in self.scanners:
            self.bot.loop.create_task(scanner.close())
