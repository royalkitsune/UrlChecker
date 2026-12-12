"""Settings loaded from environment variables (or a local, gitignored .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


class ConfigError(RuntimeError):
    """Raised when a required setting is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    discord_token: str
    safe_browsing_api_key: str
    user_cooldown_seconds: float = 30.0
    daily_scan_limit: int = 2000
    guild_ids: tuple[int, ...] = ()


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigError(f"Missing required setting {name}. See README.md > Setup.")
    return value


def _number(name: str, default: float, cast=float):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = cast(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}.") from exc
    if value < 0:
        raise ConfigError(f"{name} must not be negative.")
    return value


def load_settings() -> Settings:
    load_dotenv()
    guilds = os.getenv("DISCORD_GUILD_IDS", "").strip()
    try:
        guild_ids = tuple(int(g) for g in guilds.replace(" ", "").split(",") if g)
    except ValueError as exc:
        raise ConfigError("DISCORD_GUILD_IDS must be a comma-separated list of server IDs.") from exc
    return Settings(
        discord_token=_required("DISCORD_TOKEN"),
        safe_browsing_api_key=_required("SAFE_BROWSING_API_KEY"),
        user_cooldown_seconds=_number("SCAN_COOLDOWN_SECONDS", 30.0),
        daily_scan_limit=_number("DAILY_SCAN_LIMIT", 2000, int),
        guild_ids=guild_ids,
    )
