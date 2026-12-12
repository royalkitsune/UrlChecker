import pytest

from urlchecker import config
from urlchecker.config import ConfigError, load_settings


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setattr(config, "load_dotenv", lambda: None)  # ignore any real .env file
    for name in ("URLSCAN_API_KEY", "URLSCAN_VISIBILITY", "URLSCAN_DAILY_LIMIT", "DISCORD_GUILD_IDS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DISCORD_TOKEN", "t")
    monkeypatch.setenv("SAFE_BROWSING_API_KEY", "k")
    return monkeypatch


def test_urlscan_is_optional():
    s = load_settings()
    assert s.urlscan_api_key == "" and s.urlscan_visibility == "private" and s.urlscan_daily_limit == 40


def test_urlscan_settings(env):
    env.setenv("URLSCAN_API_KEY", " abc ")
    env.setenv("URLSCAN_VISIBILITY", "Unlisted")
    env.setenv("URLSCAN_DAILY_LIMIT", "200")
    s = load_settings()
    assert (s.urlscan_api_key, s.urlscan_visibility, s.urlscan_daily_limit) == ("abc", "unlisted", 200)


def test_bad_visibility(env):
    env.setenv("URLSCAN_VISIBILITY", "secret")
    with pytest.raises(ConfigError, match="URLSCAN_VISIBILITY"):
        load_settings()
