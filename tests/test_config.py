import os

import pytest

from urlchecker import config
from urlchecker.config import ConfigError, load_settings


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setattr(config, "load_dotenv", lambda: None)  # ignore any real .env file
    for name in list(os.environ):
        if name.startswith(("URLSCAN_", "SCAN_", "DAILY_", "DISCORD_", "SAFE_BROWSING_")):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DISCORD_TOKEN", "t")
    monkeypatch.setenv("SAFE_BROWSING_API_KEY", "k")
    return monkeypatch


def test_urlscan_is_optional():
    s = load_settings()
    assert s.urlscan_api_key == "" and s.urlscan_visibility == "unlisted" and s.urlscan_daily_limit == 500


def test_urlscan_settings(env):
    env.setenv("URLSCAN_API_KEY", " abc ")
    env.setenv("URLSCAN_VISIBILITY", "Private")
    env.setenv("URLSCAN_DAILY_LIMIT", "200")
    s = load_settings()
    assert (s.urlscan_api_key, s.urlscan_visibility, s.urlscan_daily_limit) == ("abc", "private", 200)


def test_bad_visibility(env):
    env.setenv("URLSCAN_VISIBILITY", "secret")
    with pytest.raises(ConfigError, match="URLSCAN_VISIBILITY"):
        load_settings()


def test_urlscan_timeout_has_a_minimum(env):
    env.setenv("URLSCAN_TIMEOUT_SECONDS", "10")
    with pytest.raises(ConfigError, match="between 15 and 600"):
        load_settings()
    env.setenv("URLSCAN_TIMEOUT_SECONDS", "15")
    assert load_settings().urlscan_timeout_seconds == 15


def test_urlscan_timeout_has_a_maximum(env):
    env.setenv("URLSCAN_TIMEOUT_SECONDS", "601")
    with pytest.raises(ConfigError, match="between 15 and 600"):
        load_settings()
    env.setenv("URLSCAN_TIMEOUT_SECONDS", "600")
    assert load_settings().urlscan_timeout_seconds == 600


@pytest.mark.parametrize("value", ["nan", "inf"])
def test_non_finite_numbers_are_rejected(env, value):
    env.setenv("SCAN_COOLDOWN_SECONDS", value)
    with pytest.raises(ConfigError, match="SCAN_COOLDOWN_SECONDS"):
        load_settings()
