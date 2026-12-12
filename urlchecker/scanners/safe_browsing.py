"""Google Safe Browsing Lookup API (v4 threatMatches:find).

Safe Browsing only reports URLs that are on Google's lists of known phishing,
malware and unwanted-software sites. A "safe" result means "not on a list",
not "verified safe". The free API is for non-commercial use only.
"""

from __future__ import annotations

from urllib.parse import quote

import aiohttp

from .base import ScanError, ScanResult, Scanner, Verdict

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]

# Google's permitted-use rules require hedged wording ("suspected", "may"), a link
# to more information for each threat type, and the "Advisory provided by Google"
# attribution: https://developers.google.com/safe-browsing/v4/usage-limits
THREAT_LABELS = {
    "MALWARE": "[Suspected malware](https://developers.google.com/search/docs/monitor-debug/security/malware)",
    "SOCIAL_ENGINEERING": "[Suspected phishing / deceptive site](https://www.antiphishing.org/)",
    "UNWANTED_SOFTWARE": "[May contain unwanted software](https://www.google.com/about/unwanted-software-policy.html)",
    "POTENTIALLY_HARMFUL_APPLICATION": "[Potentially harmful app](https://developers.google.com/android/play-protect/potentially-harmful-applications)",
}

ADVISORY = "[Advisory provided by Google](https://developers.google.com/safe-browsing/v4/advisory)"


def build_request(url: str) -> dict:
    return {
        "client": {"clientId": "urlchecker-discord-bot", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": THREAT_TYPES,
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }


TRANSPARENCY_REPORT = "https://transparencyreport.google.com/safe-browsing/search?url="


def report_url(url: str) -> str | None:
    """Google's free public page with Safe Browsing's status and history for a site."""
    link = TRANSPARENCY_REPORT + quote(url, safe="")
    return link if len(link) <= 800 else None  # a longer link wouldn't fit in the embed field


def parse_response(url: str, payload: dict) -> ScanResult:
    matches = payload.get("matches") or []
    if not matches:
        return ScanResult(
            scanner=SafeBrowsingScanner.name,
            url=url,
            verdict=Verdict.SAFE,
            details="Not on Google's lists of known dangerous sites.",
            report_url=report_url(url),
        )
    # Google's rules: a warning may only be shown while its cacheDuration ("300s") is valid.
    durations = [_seconds(m.get("cacheDuration")) for m in matches]
    threats = sorted({THREAT_LABELS.get(m.get("threatType"), m.get("threatType", "Unknown")) for m in matches})
    return ScanResult(
        scanner=SafeBrowsingScanner.name,
        url=url,
        verdict=Verdict.MALICIOUS,
        threats=threats,
        details=f"Google lists this site as possibly dangerous. {ADVISORY}",
        report_url=report_url(url),
        cache_seconds=min((d for d in durations if d is not None), default=0.0),
    )


def _seconds(duration: str | None) -> float | None:
    """Parse a protobuf Duration such as "300s"; None when missing or malformed."""
    if not duration or not duration.endswith("s"):
        return None
    try:
        return float(duration[:-1])
    except ValueError:
        return None


class SafeBrowsingScanner(Scanner):
    name = "Google Safe Browsing"

    def __init__(self, api_key: str, session: aiohttp.ClientSession | None = None, timeout: float = 10.0):
        self._api_key = api_key
        self._session = session
        self._owns_session = session is None
        self._timeout = aiohttp.ClientTimeout(total=timeout)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # trust_env honours HTTPS_PROXY and similar settings, like curl and requests do.
            self._session = aiohttp.ClientSession(timeout=self._timeout, trust_env=True)
            self._owns_session = True
        return self._session

    async def scan(self, url: str) -> ScanResult:
        session = await self._get_session()
        try:
            async with session.post(
                ENDPOINT,
                # Header rather than ?key= so the key never appears in URLs or error logs.
                headers={"X-Goog-Api-Key": self._api_key},
                json=build_request(url),
                timeout=self._timeout,
            ) as resp:
                if resp.status == 200:
                    return parse_response(url, await resp.json())
                if resp.status == 429:
                    raise ScanError("Safe Browsing's daily quota is used up. Try again later.")
                if resp.status in (400, 403):
                    raise ScanError("Safe Browsing rejected the request. Check that the API key is valid and the API is enabled.")
                raise ScanError(f"Safe Browsing returned an error (HTTP {resp.status}). Try again later.")
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ScanError("Couldn't reach Google Safe Browsing. Try again in a moment.") from exc

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
