import pytest

from urlchecker.url_utils import InvalidURL, normalize_url


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "http://example.com/"),
        ("  <https://Example.COM/path?q=1#frag>  ", "https://example.com/path?q=1"),
        ("HTTP://user:pw@evil.example/x", "http://evil.example/x"),
        ("http://example.com:8080/a", "http://example.com:8080/a"),
        ("http://a.com/`x`", "http://a.com/%60x%60"),
    ],
)
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "ftp://example.com", "javascript:alert(1)", "not a url", "http://nodot", "x" * 3000, "http://[::1", "example.com:abc"])
def test_rejects(raw):
    with pytest.raises(InvalidURL):
        normalize_url(raw)


def test_long_url_embed_stays_under_discord_limits():
    from urlchecker.embeds import build_embed

    embed = build_embed(normalize_url("http://a.b/" + "." * 2030), [], [])
    assert len(embed.description) <= 4096 and len(embed) <= 6000
