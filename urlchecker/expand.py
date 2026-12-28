"""Expand short links (bit.ly, tinyurl...) so the scanners check where they really go.

Following a link means the bot's own server makes a request to it, so this is careful:

* It only ever contacts known link-shortener services. When a shortener points somewhere
  else, the bot reads that address from the ``Location`` header and stops there: it never
  loads the destination itself (the scanners and urlscan.io do that from their own servers).
* Every connection goes through a resolver that refuses private, loopback, link-local and
  other non-public IP addresses, so a shortener can't be used to reach the server's own
  network (for example Oracle's metadata service at 169.254.169.254).
* HEAD first (no page body), redirects followed by hand, at most ``MAX_HOPS`` hops,
  short timeouts, no cookies, standard ports only.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from .url_utils import MAX_URL_LENGTH, InvalidURL, normalize_url

log = logging.getLogger(__name__)

MAX_HOPS = 5
REQUEST_TIMEOUT = 5.0   # seconds per request
TOTAL_TIMEOUT = 10.0    # seconds for the whole chain
USER_AGENT = "UrlChecker-Discord-bot/1.0 (link safety checker)"
REDIRECTS = {301, 302, 303, 307, 308}

# Public link shorteners anyone can create links on. Only these are ever contacted.
SHORTENERS = frozenset({
    "bit.ly", "bitly.com", "j.mp", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id",
    "lnkd.in", "qrco.de", "bl.ink", "short.gy", "surl.li", "clck.ru", "u.to", "x.gd", "tny.im",
    "shorte.st", "adf.ly", "soo.gd", "trib.al", "dlvr.it", "fb.me", "shrtco.de", "urlz.fr",
    "lc.cx", "tiny.one", "amzn.to",
})


def is_shortener(host: str | None, shorteners: frozenset[str] = SHORTENERS) -> bool:
    """Checks whether ``host`` is a known link shortener, with or without "www."."""
    if not host:
        return False
    host = host.lower().rstrip(".")
    return host in shorteners or (host.startswith("www.") and host[4:] in shorteners)


def is_public_ip(address: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])  # drop an IPv6 zone id
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        # ::ffff:10.0.0.1 and 64:ff9b::/96 (NAT64) carry an IPv4 address; judge that instead.
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in ipaddress.ip_network("64:ff9b::/96"):
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


class BlockedAddress(OSError):
    """A host resolved only to private or otherwise non-public addresses."""


class PublicOnlyResolver(AbstractResolver):
    """Wraps a resolver and drops every non-public address it returns.

    aiohttp connects to the addresses the resolver hands back, so checking here (rather
    than resolving once to check and again to connect) also stops DNS-rebinding tricks.
    """

    def __init__(self, inner: AbstractResolver | None = None) -> None:
        self._inner = inner or aiohttp.ThreadedResolver()

    async def resolve(self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET) -> list[ResolveResult]:
        """Resolves ``host`` and returns only its public addresses.

        Raises:
            BlockedAddress: The host has no public address.
        """
        results = [r for r in await self._inner.resolve(host, port, family) if is_public_ip(r["host"])]
        if not results:
            raise BlockedAddress(f"{host} has no public address")
        return results

    async def close(self) -> None:
        """Closes the wrapped resolver."""
        await self._inner.close()


@dataclass
class Expansion:
    """Where a link leads. ``final`` equals the input when it isn't a short link."""

    url: str
    final: str
    hops: list[str] = field(default_factory=list)  # every address after the first
    problem: str | None = None  # why expansion stopped early, in plain words

    @property
    def expanded(self) -> bool:
        """Checks whether the link led somewhere else."""
        return self.final != self.url


class Expander:
    """Follows short links to find where they lead."""
    def __init__(
        self,
        shorteners: frozenset[str] = SHORTENERS,
        *,
        max_hops: int = MAX_HOPS,
        request_timeout: float = REQUEST_TIMEOUT,
        total_timeout: float = TOTAL_TIMEOUT,
        ports: tuple[int | None, ...] = (None, 80, 443),
        allow_private: bool = False,  # tests only: lets them use a local server
    ) -> None:
        self.shorteners = shorteners
        self.max_hops = max_hops
        self.request_timeout = request_timeout
        self.total_timeout = total_timeout
        self.ports = ports
        self.allow_private = allow_private
        self._session: aiohttp.ClientSession | None = None

    def _may_fetch(self, url: str) -> bool:
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            return False
        return (
            parts.scheme in ("http", "https")
            and port in self.ports
            and is_shortener(parts.hostname, self.shorteners)
        )

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            resolver = aiohttp.ThreadedResolver() if self.allow_private else PublicOnlyResolver()
            self._session = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(resolver=resolver, limit=10),
                timeout=aiohttp.ClientTimeout(total=self.request_timeout),
                cookie_jar=aiohttp.DummyCookieJar(),
                headers={"User-Agent": USER_AGENT},
                # No proxy: requests must go straight out through the guarded resolver.
                trust_env=False,
            )
        return self._session

    async def expand(self, url: str) -> Expansion:
        """Follows ``url`` while it points at a short-link service. Never raises."""
        result = Expansion(url, url)
        if not self._may_fetch(url):
            return result
        try:
            await asyncio.wait_for(self._follow(result), self.total_timeout)
        except TimeoutError:
            result.problem = "the short link took too long to answer"
        except (aiohttp.ClientError, OSError) as exc:
            # aiohttp wraps the resolver's BlockedAddress in a connection error.
            if isinstance(exc, BlockedAddress) or isinstance(getattr(exc, "os_error", None) or exc.__cause__, BlockedAddress):
                log.warning("Refused to follow %s: it resolves to a non-public address", url)
                result.problem = "the short link's server has no public address"
            else:
                log.info("Couldn't expand %s: %r", url, exc)
                result.problem = "couldn't reach the short-link service"
        return result

    async def _follow(self, result: Expansion) -> None:
        current = result.url
        for _ in range(self.max_hops):
            location = await self._location(current)
            if location is None:
                return  # no redirect: this is where the link ends
            target = urljoin(current, location.strip()).replace(" ", "%20")
            if urlsplit(target).scheme.lower() not in ("http", "https"):  # mailto:, javascript:, data:...
                result.problem = "the short link points to something that isn't a web address"
                return
            try:
                nxt = normalize_url(target)
            except InvalidURL:
                if len(target) > MAX_URL_LENGTH:
                    result.problem = "the address it leads to is too long to check"
                else:
                    result.problem = "the short link points to something that isn't a web address"
                return
            if nxt == current or nxt in result.hops:
                result.problem = "the short link redirects in a loop"
                return
            result.hops.append(nxt)
            result.final = nxt
            if not self._may_fetch(nxt):
                return  # left the shorteners: report it, but never load it ourselves
            current = nxt
        result.problem = f"the short link redirects more than {self.max_hops} times"

    async def _location(self, url: str) -> str | None:
        """Gets the redirect target of ``url``, or None if it doesn't redirect."""
        session = self._get_session()
        for method in ("HEAD", "GET"):  # some shorteners only redirect on GET
            # GET never reads the body: the response is closed as soon as headers arrive.
            async with session.request(method, url, allow_redirects=False) as resp:
                if resp.status in REDIRECTS and resp.headers.get("Location"):
                    return resp.headers["Location"][: MAX_URL_LENGTH + 1]  # anything longer is refused anyway
        return None

    async def close(self) -> None:
        """Closes the HTTP session."""
        if self._session is not None and not self._session.closed:
            await self._session.close()
