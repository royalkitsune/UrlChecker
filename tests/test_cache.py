from urlchecker.scanners import CachedScanner, ScanError, ScanResult, Scanner, Verdict
from urlchecker.scanners.safe_browsing import parse_response, report_url


class Counting(Scanner):
    name = "Fake"

    def __init__(self, cache_seconds=None, fail=False):
        self.calls = 0
        self.cache_seconds = cache_seconds
        self.fail = fail

    async def scan(self, url):
        self.calls += 1
        if self.fail:
            raise ScanError("down")
        return ScanResult(self.name, url, Verdict.SAFE, cache_seconds=self.cache_seconds)


def make(inner, ttl=300, max_entries=1000):
    now = [0.0]
    return now, CachedScanner(inner, ttl=ttl, max_entries=max_entries, clock=lambda: now[0])


async def test_reuses_until_ttl():
    inner = Counting()
    now, cache = make(inner)
    await cache.scan("http://a/")
    await cache.scan("http://a/")
    assert inner.calls == 1 and cache.name == "Fake"
    now[0] = 301
    await cache.scan("http://a/")
    assert inner.calls == 2


async def test_backend_can_shorten_ttl():
    inner = Counting(cache_seconds=10)
    now, cache = make(inner)
    await cache.scan("http://a/")
    now[0] = 11
    await cache.scan("http://a/")
    assert inner.calls == 2


async def test_zero_cache_seconds_is_not_cached():
    inner = Counting(cache_seconds=0)
    _, cache = make(inner)
    await cache.scan("http://a/")
    await cache.scan("http://a/")
    assert inner.calls == 2


async def test_errors_are_not_cached():
    inner = Counting(fail=True)
    _, cache = make(inner)
    for _ in range(2):
        try:
            await cache.scan("http://a/")
        except ScanError:
            pass
    assert inner.calls == 2


async def test_size_is_bounded():
    inner = Counting()
    _, cache = make(inner, max_entries=2)
    for u in ("http://a/", "http://b/", "http://c/"):
        await cache.scan(u)
    await cache.scan("http://a/")  # evicted, so fetched again
    assert inner.calls == 4


def test_safe_browsing_warning_uses_cache_duration():
    r = parse_response("http://bad/", {"matches": [
        {"threatType": "MALWARE", "cacheDuration": "300s"},
        {"threatType": "SOCIAL_ENGINEERING", "cacheDuration": "120.5s"},
    ]})
    assert r.cache_seconds == 120.5
    assert parse_response("http://bad/", {"matches": [{"threatType": "MALWARE"}]}).cache_seconds == 0
    assert parse_response("http://ok/", {}).cache_seconds is None


def test_report_url():
    assert report_url("http://a.example/?q=1") == (
        "https://transparencyreport.google.com/safe-browsing/search?url=http%3A%2F%2Fa.example%2F%3Fq%3D1"
    )
    assert report_url("http://a.example/" + "x" * 2000) is None
    assert parse_response("http://ok/", {}).report_url.startswith("https://transparencyreport")


async def test_same_link_at_once_shares_one_scan():
    import asyncio

    class Slow(Counting):
        slow = True

        async def scan(self, url):
            self.calls += 1
            await asyncio.sleep(0.01)
            return ScanResult(self.name, url, Verdict.SAFE)

    inner = Slow()
    _, cache = make(inner)
    a, b = await asyncio.gather(cache.scan("http://a/"), cache.scan("http://a/"))
    assert a is b and inner.calls == 1 and cache.slow is True
    assert cache._inflight == {}
