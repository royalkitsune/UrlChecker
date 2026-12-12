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

    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidURL("Only http:// and https:// links can be checked.")
    host = parts.hostname
    if not host or ("." not in host and host != "localhost" and ":" not in host):
        raise InvalidURL("That doesn't look like a valid web address.")

    netloc = parts.netloc.rsplit("@", 1)[-1].lower()  # drop any user:password@ part
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
