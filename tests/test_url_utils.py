import pytest

from urlchecker.url_utils import InvalidURL, normalize_url


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "http://example.com/"),
        ("  <https://Example.COM/path?q=1#frag>  ", "https://example.com/path?q=1"),
        ("HTTP://user:pw@evil.example/x", "http://evil.example/x"),
        ("http://example.com:8080/a", "http://example.com:8080/a"),
    ],
)
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "ftp://example.com", "javascript:alert(1)", "not a url", "http://nodot", "x" * 3000])
def test_rejects(raw):
    with pytest.raises(InvalidURL):
        normalize_url(raw)
