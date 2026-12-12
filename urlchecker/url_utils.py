"""Validation and normalisation of user-supplied URLs."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048


class InvalidURL(ValueError):
    """The input is not a scannable http(s) URL."""


def normalize_url(raw: str) -> str:
    """Return a clean http(s) URL, adding ``http://`` when no scheme is given."""
    text = raw.strip().strip("<>")  # Discord users often wrap links in <> to hide previews
    if not text:
        raise InvalidURL("Please give me a URL to check.")
    if len(text) > MAX_URL_LENGTH:
        raise InvalidURL("That URL is too long to check.")
    if any(ch.isspace() for ch in text):
        raise InvalidURL("URLs can't contain spaces.")
    if "://" not in text:
        text = "http://" + text

    try:
        parts = urlsplit(text)
        parts.port  # raises ValueError for a bad port such as "example.com:abc"
    except ValueError as exc:  # e.g. a broken IPv6 address like "http://[::1"
        raise InvalidURL("That doesn't look like a valid web address.") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidURL("Only http:// and https:// links can be checked.")
    host = parts.hostname
    if not host or ("." not in host and host != "localhost" and ":" not in host):
        raise InvalidURL("That doesn't look like a valid web address.")

    netloc = parts.netloc.rsplit("@", 1)[-1].lower()  # drop any user:password@ part
    url = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    # A backtick would break out of the code span the URL is shown in.
    return url.replace("`", "%60")
