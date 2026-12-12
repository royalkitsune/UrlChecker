"""Entry point: python bot.py"""

from __future__ import annotations

import logging
import sys

import discord

from urlchecker.cog import ScanCog
from urlchecker.config import ConfigError, load_settings
from urlchecker.cooldown import RateLimiter
from urlchecker.scanners import SafeBrowsingScanner, Scanner


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = load_settings()
    except ConfigError as exc:
        sys.exit(f"Config error: {exc}")

    # Slash commands don't need the privileged message-content intent.
    # debug_guilds registers /scan per server so it shows up instantly; empty = global.
    bot = discord.Bot(intents=discord.Intents.default(), debug_guilds=list(settings.guild_ids) or None)

    scanners: list[Scanner] = [SafeBrowsingScanner(settings.safe_browsing_api_key)]
    # Follow-up: append a UrlscanScanner here once it exists.

    limiter = RateLimiter(settings.user_cooldown_seconds, settings.daily_scan_limit)
    bot.add_cog(ScanCog(bot, scanners, limiter))

    @bot.event
    async def on_ready():
        logging.info("Logged in as %s (id %s)", bot.user, bot.user.id)

    bot.run(settings.discord_token)


if __name__ == "__main__":
    main()
