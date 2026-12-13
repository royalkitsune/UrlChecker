import asyncio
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
    embed = ctx.responses[-1][1]["embeds"][0]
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


async def test_message_command_scans_each_link_privately():
    cog, scanner = make_cog(daily=100)
    ctx = FakeCtx()
    msg = SimpleNamespace(content="see https://a.example/ and https://b.example/x.")
    await cog.scan_message.callback(cog, ctx, msg)
    assert scanner.calls == ["https://a.example/", "https://b.example/x"]
    assert ctx.deferred is True and len(ctx.responses[-1][1]["embeds"]) == 2
    assert cog.limiter.daily.count == 2


async def test_message_command_without_links():
    cog, scanner = make_cog()
    ctx = FakeCtx()
    await cog.scan_message.callback(cog, ctx, SimpleNamespace(content="no links here"))
    assert "couldn't find" in ctx.responses[0][0] and scanner.calls == []


async def test_message_command_respects_daily_cap():
    cog, scanner = make_cog(daily=1)
    ctx = FakeCtx()
    await cog.scan_message.callback(cog, ctx, SimpleNamespace(content="https://a.example https://b.example"))
    assert "limit" in ctx.responses[0][0] and scanner.calls == []


async def test_registers_both_commands_and_minimal_intents():
    cog, _ = make_cog()
    names = {c.name: type(c).__name__ for c in cog.get_commands()}
    assert names == {"scan": "SlashCommand", "Scan links": "MessageCommand"}
    intents = discord.Intents(guilds=True)
    assert intents.guilds and not intents.messages and not intents.message_content


class Clean(Scanner):
    name = "Google Safe Browsing"

    def __init__(self, verdict=Verdict.SAFE, fail=False):
        self.verdict = verdict
        self.fail = fail
        self.calls = []

    async def scan(self, url):
        self.calls.append(url)
        if self.fail:
            from urlchecker.scanners import ScanError
            raise ScanError("down")
        return ScanResult(self.name, url, self.verdict, details="checked")


class Live(Scanner):
    name = "urlscan.io"
    slow = True

    def __init__(self, verdict=Verdict.SAFE, crash=False, hang=False):
        self.verdict = verdict
        self.crash = crash
        self.hang = hang
        self.calls = []

    async def scan(self, url):
        self.calls.append(url)
        if self.crash:
            raise RuntimeError("boom")
        if self.hang:
            await asyncio.sleep(10)
        return ScanResult(self.name, url, self.verdict, details="live")


class EditableCtx(FakeCtx):
    def __init__(self):
        super().__init__()
        self.edits = []

    async def _send(self, **kw):
        self.responses.append((None, kw))
        return SimpleNamespace(edit=self._edit)

    async def _edit(self, **kw):
        self.edits.append(kw)


def live_cog(fast, slow, slow_timeout=120):
    return ScanCog(discord.Bot(), [fast, slow], RateLimiter(0, 100), slow_timeout=slow_timeout)


def field(embed, name):
    return next(f.value for f in embed.fields if f.name == name)


async def test_clean_link_is_sent_then_edited_with_live_scan():
    fast, slow = Clean(), Live(verdict=Verdict.MALICIOUS)
    cog = live_cog(fast, slow)
    ctx = EditableCtx()
    await call(cog, ctx, "new-phish.example")
    first = ctx.responses[-1][1]["embeds"][0]
    assert "Scanning the live page" in field(first, "urlscan.io") and "No known threats" in first.title
    assert ctx.responses[-1][1]["wait"] is True
    assert len(ctx.edits) == 1
    edited = ctx.edits[0]["embeds"][0]
    assert "likely dangerous" in edited.title and "Scanning" not in str([f.value for f in edited.fields])
    assert slow.calls == ["http://new-phish.example/"]


async def test_flagged_link_skips_live_scan():
    fast, slow = Clean(verdict=Verdict.MALICIOUS), Live()
    cog = live_cog(fast, slow)
    ctx = EditableCtx()
    await call(cog, ctx, "evil.example")
    embed = ctx.responses[-1][1]["embeds"][0]
    assert "skipped: already flagged by Google Safe Browsing" in field(embed, "urlscan.io")
    assert slow.calls == [] and ctx.edits == []


async def test_safe_browsing_error_still_runs_live_scan():
    fast, slow = Clean(fail=True), Live()
    cog = live_cog(fast, slow)
    ctx = EditableCtx()
    await call(cog, ctx, "a.example")
    assert slow.calls == ["http://a.example/"]
    edited = ctx.edits[0]["embeds"][0]
    assert "Google Safe Browsing: down" in str([f.value for f in edited.fields])
    assert "Couldn't get a clear answer" in edited.title and "live page scan" not in edited.footer.text


async def test_live_scan_crash_keeps_safe_browsing():
    cog = live_cog(Clean(), Live(crash=True))
    ctx = EditableCtx()
    await call(cog, ctx, "a.example")
    edited = ctx.edits[0]["embeds"][0]
    assert field(edited, "Google Safe Browsing").endswith("checked")
    assert "urlscan.io: something went wrong." in field(edited, "Problem")


async def test_live_scan_timeout_edits_with_problem():
    cog = live_cog(Clean(), Live(hang=True), slow_timeout=0.05)
    ctx = EditableCtx()
    await call(cog, ctx, "a.example")
    assert "took too long" in field(ctx.edits[0]["embeds"][0], "Problem")


async def test_several_links_edit_once_and_only_clean_ones_are_scanned():
    class Mixed(Clean):
        async def scan(self, url):
            self.calls.append(url)
            verdict = Verdict.MALICIOUS if "bad" in url else Verdict.SAFE
            return ScanResult(self.name, url, verdict, details="checked")

    fast, slow = Mixed(), Live()
    cog = live_cog(fast, slow)
    ctx = EditableCtx()
    await cog.scan_message.callback(cog, ctx, SimpleNamespace(content="https://bad.example https://ok.example https://ok2.example"))
    assert slow.calls == ["https://ok.example/", "https://ok2.example/"]
    assert len(ctx.edits) == 1 and len(ctx.edits[0]["embeds"]) == 3


async def test_one_slow_link_does_not_hide_the_others():
    class SometimesHangs(Live):
        async def scan(self, url):
            self.calls.append(url)
            if "slow" in url:
                await asyncio.sleep(10)
            return ScanResult(self.name, url, Verdict.SAFE, details="live")

    cog = live_cog(Clean(), SometimesHangs(), slow_timeout=0.05)
    ctx = EditableCtx()
    await cog.scan_message.callback(cog, ctx, SimpleNamespace(content="https://ok.example https://slow.example"))
    ok, slow = ctx.edits[0]["embeds"]
    assert field(ok, "urlscan.io").endswith("live") and "live page scan" in ok.footer.text
    assert "took too long" in field(slow, "Problem") and "live page scan" not in slow.footer.text


async def test_footer_only_claims_a_live_scan_when_one_ran():
    cog = live_cog(Clean(verdict=Verdict.MALICIOUS), Live())
    ctx = EditableCtx()
    await call(cog, ctx, "evil.example")
    assert "live page scan" not in ctx.responses[-1][1]["embeds"][0].footer.text


async def test_footer_skips_live_scan_claim_when_urlscan_refused():
    cog = live_cog(Clean(), Live(verdict=Verdict.UNKNOWN))
    ctx = EditableCtx()
    await call(cog, ctx, "a.example")
    assert "live page scan" not in ctx.edits[0]["embeds"][0].footer.text


async def test_failed_edit_replaces_the_scanning_line():
    cog = live_cog(Clean(), Live())
    ctx = EditableCtx()
    calls = []

    async def flaky_edit(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise discord.HTTPException(SimpleNamespace(status=400, reason="Bad Request"), "too long")

    ctx._edit = flaky_edit
    await call(cog, ctx, "a.example")
    final = calls[-1]["embeds"][0]
    assert len(calls) == 2 and "Couldn't show the live scan result" in field(final, "Problem")
    assert "Scanning" not in str([f.value for f in final.fields])


async def test_unknown_live_scan_keeps_the_safe_headline():
    cog = live_cog(Clean(), Live(verdict=Verdict.UNKNOWN))
    ctx = EditableCtx()
    await call(cog, ctx, "new.example")
    assert "No known threats" in ctx.edits[0]["embeds"][0].title


async def test_failed_edit_keeps_a_malicious_live_verdict_red():
    class Linked(Live):
        async def scan(self, url):
            return ScanResult(self.name, url, Verdict.MALICIOUS, details="live", report_url="https://urlscan.io/result/x/")

    cog = live_cog(Clean(), Linked())
    ctx = EditableCtx()
    calls = []

    async def flaky_edit(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise discord.HTTPException(SimpleNamespace(status=400, reason="Bad Request"), "too long")

    ctx._edit = flaky_edit
    await call(cog, ctx, "a.example")
    final = calls[-1]["embeds"][0]
    assert len(calls) == 2 and "likely dangerous" in final.title
    assert field(final, "urlscan.io").startswith("⛔ Flagged by the live scan.")


async def test_failed_edit_keeps_the_report_link_of_a_slow_unknown_result():
    class Slow(Live):
        async def scan(self, url):
            return ScanResult(self.name, url, Verdict.UNKNOWN, details="The live scan is taking a while.\nmore",
                              report_url="https://urlscan.io/result/x/")

    cog = live_cog(Clean(), Slow())
    ctx = EditableCtx()
    calls = []

    async def flaky_edit(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise discord.HTTPException(SimpleNamespace(status=400, reason="Bad Request"), "too long")

    ctx._edit = flaky_edit
    await call(cog, ctx, "a.example")
    final = calls[-1]["embeds"][0]
    assert "https://urlscan.io/result/x/" in field(final, "urlscan.io") and "more" not in field(final, "urlscan.io")


async def test_slow_error_does_not_downgrade_a_safe_headline():
    cog = live_cog(Clean(), Live(crash=True))
    ctx = EditableCtx()
    await call(cog, ctx, "a.example")
    assert "No known threats" in ctx.edits[0]["embeds"][0].title


def test_hard_cut_keeps_the_report_link():
    from urlchecker.embeds import build_embed, fit_to_message
    link = "[More details](https://urlscan.io/result/x/)"
    embeds = []
    for _ in range(5):
        e = build_embed("https://a.example/", [], [])
        for n in ("A", "B"):
            e.add_field(name=n, value="x" * 500 + "\n" + link, inline=False)
        e.add_field(name="C", value=("y" * 1000) + "\n" + link, inline=False)
        embeds.append(e)
    assert sum(len(e) for e in embeds) > 6000
    fit_to_message(embeds)
    assert sum(len(e) for e in embeds) <= 6000
    assert all(f.value.endswith("\n" + link) for e in embeds for f in e.fields)


class FakeExpander:
    def __init__(self, mapping, problem=None, crash=False):
        self.mapping = mapping
        self.problem = problem
        self.crash = crash
        self.closed = False

    async def expand(self, url):
        from urlchecker.expand import Expansion
        if self.crash:
            raise RuntimeError("boom")
        final = self.mapping.get(url, url)
        return Expansion(url, final, [final] if final != url else [], self.problem)

    async def close(self):
        self.closed = True


async def test_short_link_is_scanned_at_its_destination():
    fast, slow = Clean(), Live()
    expander = FakeExpander({"https://bit.ly/abc": "https://phish.example/login"})
    cog = ScanCog(discord.Bot(), [fast, slow], RateLimiter(0, 100), expander=expander)
    ctx = EditableCtx()
    await call(cog, ctx, "https://bit.ly/abc")
    # The destination gets every scanner; the short link itself only the fast list check.
    assert fast.calls == ["https://phish.example/login", "https://bit.ly/abc"]
    assert slow.calls == ["https://phish.example/login"]
    assert [f.name for f in embed_fields(ctx)] == ["Google Safe Browsing", "urlscan.io"]
    embed = ctx.edits[-1]["embeds"][0]
    assert "hxxps://bit[.]ly/abc" in embed.description
    assert "Leads to `hxxps://phish[.]example/login`" in embed.description


async def test_expansion_problem_is_shown_and_short_link_scanned():
    fast = Clean()
    cog = ScanCog(discord.Bot(), [fast], RateLimiter(0, 100), expander=FakeExpander({}, problem="the short link took too long to answer"))
    ctx = FakeCtx()
    await call(cog, ctx, "https://bit.ly/abc")
    embed = ctx.responses[-1][1]["embeds"][0]
    assert fast.calls == ["https://bit.ly/abc"]
    assert "Couldn't follow it: the short link took too long" in field(embed, "Short link")
    assert "Leads to" not in embed.description


async def test_expander_crash_does_not_stop_the_scan():
    fast = Clean()
    cog = ScanCog(discord.Bot(), [fast], RateLimiter(0, 100), expander=FakeExpander({}, crash=True))
    ctx = FakeCtx()
    await call(cog, ctx, "https://bit.ly/abc")
    assert fast.calls == ["https://bit.ly/abc"]
    assert "something went wrong" in field(ctx.responses[-1][1]["embeds"][0], "Short link")


async def test_lookalike_warning_is_shown_but_does_not_change_the_verdict():
    fast = Clean()
    cog = ScanCog(discord.Bot(), [fast], RateLimiter(0, 100))
    ctx = FakeCtx()
    await call(cog, ctx, "https://paypa1.com/login")
    embed = ctx.responses[-1][1]["embeds"][0]
    assert "No known threats" in embed.title and embed.colour == discord.Colour.green()
    assert embed.fields[0].name == "⚠️ Lookalike address"
    assert "Looks like `paypal.com`" in embed.fields[0].value


async def test_lookalike_checks_the_destination_of_a_short_link():
    cog = ScanCog(discord.Bot(), [Clean()], RateLimiter(0, 100), expander=FakeExpander({"https://bit.ly/x": "https://dlscord.com/nitro"}))
    ctx = FakeCtx()
    await call(cog, ctx, "https://bit.ly/x")
    assert "misspelling of `discord.com`" in field(ctx.responses[-1][1]["embeds"][0], "⚠️ Lookalike address")


async def test_ordinary_link_has_no_extra_fields():
    cog = ScanCog(discord.Bot(), [Clean()], RateLimiter(0, 100), expander=FakeExpander({}))
    ctx = FakeCtx()
    await call(cog, ctx, "https://example.com/")
    embed = ctx.responses[-1][1]["embeds"][0]
    assert [f.name for f in embed.fields] == ["Google Safe Browsing"]
    assert "Leads to" not in embed.description


def embed_fields(ctx):
    return (ctx.edits[-1] if getattr(ctx, "edits", None) else ctx.responses[-1][1])["embeds"][0].fields


class ListedShortLink(Clean):
    async def scan(self, url):
        self.calls.append(url)
        verdict = Verdict.MALICIOUS if "bit.ly" in url else Verdict.SAFE
        return ScanResult(self.name, url, verdict, threats=["Phishing"] if verdict is Verdict.MALICIOUS else [], details="checked")


async def test_flagged_short_link_is_reported_even_if_destination_is_clean():
    fast, slow = ListedShortLink(), Live()
    expander = FakeExpander({"https://bit.ly/abc": "https://landing.example/"})
    cog = ScanCog(discord.Bot(), [fast, slow], RateLimiter(0, 100), expander=expander)
    ctx = EditableCtx()
    await call(cog, ctx, "https://bit.ly/abc")
    embed = ctx.responses[-1][1]["embeds"][0]
    assert "likely dangerous" in embed.title
    assert "short link itself is on the list" in field(embed, "Google Safe Browsing (short link)")
    assert slow.calls == [] and ctx.edits == []  # flagged, so no live scan is spent


async def test_links_with_the_same_destination_share_scans():
    fast, slow = Clean(), Live()
    expander = FakeExpander({"https://bit.ly/a": "https://evil.example/x", "https://tinyurl.com/b": "https://evil.example/x"})
    cog = ScanCog(discord.Bot(), [fast, slow], RateLimiter(0, 100), expander=expander)
    ctx = EditableCtx()
    msg = SimpleNamespace(content="https://bit.ly/a and https://tinyurl.com/b")
    await cog.scan_message.callback(cog, ctx, msg)
    assert slow.calls == ["https://evil.example/x"]
    assert fast.calls.count("https://evil.example/x") == 1
    assert len(ctx.edits[-1]["embeds"]) == 2


def test_long_destination_line_is_cut_with_its_code_span_closed():
    from urlchecker.embeds import MESSAGE_LIMIT, build_embed, fit_to_message
    from urlchecker.expand import Expansion
    short = "https://bit.ly/abc"
    final = "https://dest.example/" + "p" * 280
    result = ScanResult("Google Safe Browsing", final, Verdict.SAFE, details="checked\n" + "x" * 900)
    embeds = fit_to_message([build_embed(short, [result], [], expansion=Expansion(short, final, [final])) for _ in range(5)])
    assert sum(len(e) for e in embeds) <= MESSAGE_LIMIT
    first, second = embeds[0].description.split("\n")
    assert first == "`hxxps://bit[.]ly/abc`"
    assert second.startswith("↪️ Leads to `hxxps://dest[.]example/") and second.endswith("…`")
