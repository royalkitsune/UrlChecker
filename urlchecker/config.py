"""Settings loaded from environment variables (or a local, gitignored .env file)."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass

from dotenv import load_dotenv

from .scanners.urlscan import VISIBILITIES as URLSCAN_VISIBILITIES


MIN_URLSCAN_TIMEOUT = 15.0
MAX_URLSCAN_TIMEOUT = 600.0


class ConfigError(RuntimeError):
    """Raised when a required setting is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Holds the bot's settings, which load_settings reads from environment variables."""
    discord_token: str
    safe_browsing_api_key: str
    user_cooldown_seconds: float = 30.0
    daily_scan_limit: int = 2000
    guild_ids: tuple[int, ...] = ()
    # urlscan.io is optional: with no key the bot runs Safe Browsing only.
    urlscan_api_key: str = ""
    urlscan_visibility: str = "unlisted"
    urlscan_daily_limit: int = 500
    urlscan_cache_seconds: float = 3600.0
    urlscan_timeout_seconds: float = 90.0
    urlscan_reuse_hours: float = 24.0


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigError(f"Missing required setting {name}. See README.md > Setup.")
    return value


def _timeout() -> float:
    value = _number("URLSCAN_TIMEOUT_SECONDS", 90.0)
    if not MIN_URLSCAN_TIMEOUT <= value <= MAX_URLSCAN_TIMEOUT:
        raise ConfigError(
            f"URLSCAN_TIMEOUT_SECONDS must be between {MIN_URLSCAN_TIMEOUT:g} and {MAX_URLSCAN_TIMEOUT:g}."
        )
    return value


def _number(name: str, default: float, cast=float):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = cast(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}.") from exc
    if not math.isfinite(value):
        raise ConfigError(f"{name} must be a finite number, got {raw!r}.")
    if value < 0:
        raise ConfigError(f"{name} must not be negative.")
    return value


def load_settings() -> Settings:
    """Reads the settings from environment variables and the local .env file.

    Raises:
        ConfigError: A required setting is missing, or a value is invalid.
    """
    load_dotenv()
    guilds = os.getenv("DISCORD_GUILD_IDS", "").strip()
    try:
        guild_ids = tuple(int(g) for g in guilds.replace(" ", "").split(",") if g)
    except ValueError as exc:
        raise ConfigError("DISCORD_GUILD_IDS must be a comma-separated list of server IDs.") from exc
    visibility = os.getenv("URLSCAN_VISIBILITY", "").strip().lower() or "unlisted"
    if visibility not in URLSCAN_VISIBILITIES:
        raise ConfigError("URLSCAN_VISIBILITY must be private, unlisted or public.")
    return Settings(
        discord_token=_required("DISCORD_TOKEN"),
        safe_browsing_api_key=_required("SAFE_BROWSING_API_KEY"),
        user_cooldown_seconds=_number("SCAN_COOLDOWN_SECONDS", 30.0),
        daily_scan_limit=_number("DAILY_SCAN_LIMIT", 2000, int),
        guild_ids=guild_ids,
        urlscan_api_key=os.getenv("URLSCAN_API_KEY", "").strip(),
        urlscan_visibility=visibility,
        urlscan_daily_limit=_number("URLSCAN_DAILY_LIMIT", 500, int),
        urlscan_cache_seconds=_number("URLSCAN_CACHE_SECONDS", 3600.0),
        urlscan_timeout_seconds=_timeout(),
        urlscan_reuse_hours=_number("URLSCAN_REUSE_HOURS", 24.0),
    )
