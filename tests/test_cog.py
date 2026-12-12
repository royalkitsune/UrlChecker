from types import SimpleNamespace

import discord

from urlchecker.cog import ScanCog
from urlchecker.cooldown import RateLimiter
from urlchecker.scanners import ScanResult, Scanner, Verdict


class Bad(Scanner):
    name = "Fake"

    def __init__(self):
        self.calls = []

    async def scan(self, url):
        self.calls.append(url)
        return ScanResult(self.name, url, Verdict.MALICIOUS, threats=["Malware"], details="flagged")


class FakeCtx:
    def __init__(self, user_id=1):
        self.author = SimpleNamespace(id=user_id)
        self.responses = []
        self.deferred = None
        self.followup = SimpleNamespace(send=self._send)

    async def respond(self, content=None, **kw):
        self.responses.append((content, kw))

    async def defer(self, ephemeral=False):
        self.deferred = ephemeral

    async def _send(self, **kw):
        self.responses.append((None, kw))


def make_cog(cooldown=30, daily=100):
    scanner = Bad()
    bot = discord.Bot()
    cog = ScanCog(bot, [scanner], RateLimiter(cooldown, daily))
    return cog, scanner


async def call(cog, ctx, url, private=False):
    await cog.scan.callback(cog, ctx, url, private)


async def test_scan_flow_and_cooldown():
    cog, scanner = make_cog()
    ctx = FakeCtx()
    await call(cog, ctx, "evil.example")
    assert scanner.calls == ["http://evil.example/"]
    embed = ctx.responses[-1][1]["embed"]
    assert "likely dangerous" in embed.title and ctx.deferred is False

    ctx2 = FakeCtx()
    await call(cog, ctx2, "evil.example")
    assert "Slow down" in ctx2.responses[0][0]
    assert len(scanner.calls) == 1


async def test_invalid_url_does_not_use_quota():
    cog, scanner = make_cog()
    ctx = FakeCtx()
    await call(cog, ctx, "ftp://x.example")
    assert ctx.responses[0][1]["ephemeral"] is True
    assert scanner.calls == [] and cog.limiter.retry_after(1) == 0


async def test_daily_limit():
    cog, scanner = make_cog(cooldown=0, daily=1)
    await call(cog, FakeCtx(1), "a.example")
    ctx = FakeCtx(2)
    await call(cog, ctx, "b.example")
    assert "limit" in ctx.responses[0][0] and len(scanner.calls) == 1


async def test_private_results_are_ephemeral():
    cog, _ = make_cog()
    ctx = FakeCtx()
    await call(cog, ctx, "a.example", private=True)
    assert ctx.deferred is True and ctx.responses[-1][1]["ephemeral"] is True
