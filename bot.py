"""Starts the bot. Run it with `python bot.py`."""

from __future__ import annotations

import logging
import sys

import discord

from urlchecker.cog import ScanCog
from urlchecker.config import ConfigError, load_settings
from urlchecker.cooldown import DailyCounter, RateLimiter
from urlchecker.expand import Expander
from urlchecker.scanners import CachedScanner, SafeBrowsingScanner, Scanner, UrlscanScanner


def main() -> None:
    """Loads the settings, builds the scanners, and runs the bot until it stops."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = load_settings()
    except ConfigError as exc:
        sys.exit(f"Config error: {exc}")

    # Commands arrive as interactions, so the bot only needs the "guilds" intent.
    # Skipping the rest (messages, reactions, typing...) cuts gateway traffic and memory.
    # debug_guilds registers the commands per server so they show up instantly; empty = global.
    bot = discord.Bot(intents=discord.Intents(guilds=True), debug_guilds=list(settings.guild_ids) or None)

    # Results are reused for up to 5 minutes, so that repeat scans of a link don't use API quota.
    scanners: list[Scanner] = [CachedScanner(SafeBrowsingScanner(settings.safe_browsing_api_key), ttl=300)]
    if settings.urlscan_api_key:
        # The live page scan runs only for links Safe Browsing didn't flag. Flagged results are
        # kept for URLSCAN_CACHE_SECONDS (1 hour by default); clean results are never kept.
        urlscan = UrlscanScanner(
            settings.urlscan_api_key,
            visibility=settings.urlscan_visibility,
            budget=DailyCounter(settings.urlscan_daily_limit),
            timeout=settings.urlscan_timeout_seconds,
            reuse_hours=settings.urlscan_reuse_hours,
        )
        scanners.append(CachedScanner(urlscan, ttl=settings.urlscan_cache_seconds))
        logging.info("urlscan.io enabled (%s scans, %s per day)", settings.urlscan_visibility, settings.urlscan_daily_limit or "no cap")
    else:
        logging.info("urlscan.io disabled: URLSCAN_API_KEY is not set")

    limiter = RateLimiter(settings.user_cooldown_seconds, settings.daily_scan_limit)
    # The scanner limits itself to urlscan_timeout_seconds. The extra minute is a margin for
    # requests that run past that limit.
    # Short links are followed (known shortener services only) so the scanners see the real destination.
    bot.add_cog(ScanCog(bot, scanners, limiter, slow_timeout=settings.urlscan_timeout_seconds + 60, expander=Expander()))

    @bot.event
    async def on_ready():
        logging.info("Logged in as %s (id %s)", bot.user, bot.user.id)

    bot.run(settings.discord_token)


if __name__ == "__main__":
    main()
