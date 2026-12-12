import pytest
from aiohttp import web
from conftest import serve

from urlchecker.cooldown import DailyCounter
from urlchecker.embeds import build_embed
from urlchecker.scanners import ScanError, Verdict
from urlchecker.scanners import urlscan
from urlchecker.scanners.urlscan import UrlscanScanner, parse_result

UUID = "68e26c59-2eae-437b-aeb1-cf750fafe7d7"

# Shaped like a real urlscan.io result (December 2026), with made-up values.
CLEAN = {
    "verdicts": {
        "overall": {"score": 0, "categories": [], "brands": [], "tags": [], "malicious": False, "hasVerdicts": True},
        "urlscan": {"score": 0, "categories": [], "brands": [], "tags": [], "malicious": False, "hasVerdicts": False},
        # The machine-learning engine flagged a harmless page in a real result; the bot ignores it.
        "engines": {"score": 74, "malicious": True, "categories": [], "tags": ["urlscan-ml"], "hasVerdicts": True},
    },
    "page": {"url": "https://example.com/", "domain": "example.com", "title": "Example Domain",
             "country": "US", "status": "200", "asnname": "GOOGLE-CLOUD-PLATFORM - Google LLC, US"},
    "data": {"redirects": [], "inputTypes": []},
}
PHISH = {
    "verdicts": {
        "overall": {"score": 100, "categories": ["phishing"], "brands": [{"key": "microsoft", "name": "Microsoft"}],
                    "malicious": True, "hasVerdicts": True},
        "urlscan": {"score": 100, "categories": ["phishing"], "brands": [{"key": "microsoft", "name": "Microsoft"}],
                    "malicious": True},
    },
    "page": {"url": "https://login.evil.example/", "domain": "login.evil.example",
             "title": "Sign in to your account", "country": "NL", "status": "200",
             "asnname": "EXAMPLE-HOSTING - Example Hosting B.V., NL"},
    "data": {"redirects": [{"from": "a"}, {"from": "b"}], "inputTypes": ["email", "password"]},
}


def test_parse_clean_ignores_the_ml_engine():
    r = parse_result("https://example.com/", UUID, CLEAN)
    assert r.verdict is Verdict.SAFE and r.threats == []
    assert "nothing suspicious" in r.details and "Ended up" not in r.details and "password" not in r.details
    assert "Hosted by Google LLC in US." in r.details and "HTTP" not in r.details
    assert r.report_url == f"https://urlscan.io/result/{UUID}/"


def test_parse_phishing_with_brand_password_and_redirects():
    r = parse_result("https://bit.ly/abc", UUID, PHISH)
    assert r.verdict is Verdict.MALICIOUS and r.threats == ["Phishing"]
    assert "Looks like a Microsoft page." in r.details
    assert "The page asks for a password." in r.details
    assert "Ended up at `login[.]evil[.]example` after 2 redirects." in r.details
    assert "Hosted by Example Hosting B.V. in NL." in r.details


def test_overall_verdict_wins():
    data = {"verdicts": {"overall": {"malicious": False}, "urlscan": {"score": 50}}, "page": {"status": 404}}
    r = parse_result("https://a.example/", UUID, data)
    assert r.verdict is Verdict.SAFE and "HTTP 404" in r.details


def test_parse_older_format_and_missing_fields():
    r = parse_result("https://a.example/", UUID, {"verdicts": {"overall": {"malicious": True, "brands": ["PayPal"]}}})
    assert r.verdict is Verdict.MALICIOUS and "PayPal" in r.details
    assert parse_result("https://a.example/", UUID, {}).verdict is Verdict.SAFE


def test_page_text_cannot_inject_links_or_mentions():
    data = {"page": {"title": "[Click](https://evil.example) @everyone " + "x" * 300}}
    r = parse_result("https://a.example/", UUID, data)
    title = next(line for line in r.details.splitlines() if line.startswith("Title"))
    assert "\\[Click\\]" in title and "https" not in title and "@everyone" not in title and len(title) < 130


class FakeTime:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    async def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
async def fake_api():
    state = {"submit_status": 200, "submit_body": {"uuid": UUID}, "submit_headers": {},
             "results": [], "submits": [], "polls": 0,
             "search_status": 200, "search_hits": [], "searches": []}

    async def submit(request):
        state["submits"].append((dict(request.headers), dict(request.query), await request.json()))
        return web.json_response(state["submit_body"], status=state["submit_status"], headers=state["submit_headers"])

    async def result(request):
        state["polls"] += 1
        status, body = state["results"].pop(0) if state["results"] else (404, {"message": "not found"})
        return web.json_response(body, status=status)

    async def search(request):
        state["searches"].append((dict(request.headers), dict(request.query)))
        return web.json_response({"results": state["search_hits"]}, status=state["search_status"])

    app = web.Application()
    app.router.add_get("/api/v1/search", search)
    app.router.add_post("/api/v1/scan", submit)
    app.router.add_get("/api/v1/result/{uuid}/", result)
    original = urlscan.SUBMIT_ENDPOINT, urlscan.RESULT_ENDPOINT, urlscan.SEARCH_ENDPOINT
    async with serve(app) as base:
        urlscan.SEARCH_ENDPOINT = f"{base}/api/v1/search"
        urlscan.SUBMIT_ENDPOINT = f"{base}/api/v1/scan"
        urlscan.RESULT_ENDPOINT = f"{base}/api/v1/result/{{uuid}}/"
        yield state
    urlscan.SUBMIT_ENDPOINT, urlscan.RESULT_ENDPOINT, urlscan.SEARCH_ENDPOINT = original


@pytest.fixture
async def make_scanner():
    made = []

    def make(**kw):
        t = FakeTime()
        s = UrlscanScanner("secret-key", sleep=t.sleep, clock=t.clock, **kw)
        made.append(s)
        return s, t

    yield make
    for s in made:
        await s.close()


async def test_submit_then_poll_until_ready(fake_api, make_scanner):
    fake_api["results"] = [(404, {}), (404, {}), (200, CLEAN)]
    scanner, t = make_scanner(budget=DailyCounter(10))
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.SAFE
    assert t.sleeps == [10.0, 5.0, 5.0] and fake_api["polls"] == 3
    headers, query, body = fake_api["submits"][0]
    assert headers["API-Key"] == "secret-key" and "UrlCheckerBot" in headers["User-Agent"]
    assert query == {} and body == {"url": "https://example.com/", "visibility": "unlisted", "tags": ["urlchecker-bot"]}
    assert scanner.budget.count == 1


async def test_visibility_is_sent(fake_api, make_scanner):
    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner(visibility="private")
    await scanner.scan("https://example.com/")
    assert fake_api["submits"][0][2]["visibility"] == "private"
    with pytest.raises(ValueError):
        UrlscanScanner("k", visibility="secret")


async def test_gives_up_after_timeout(fake_api, make_scanner):
    scanner, t = make_scanner(timeout=90)
    r = await scanner.scan("https://slow.example/")
    assert r.verdict is Verdict.UNKNOWN and "taking a while" in r.details
    assert r.report_url.endswith(f"{UUID}/") and r.cache_seconds == 0
    assert t.now <= 90 and fake_api["polls"] == 17


@pytest.mark.parametrize("message, text", [
    ("DNS Error - Could not resolve domain", "doesn't resolve"),
    ("Scan prevented: domain is blacklisted", "won't scan"),
])
async def test_refused_links_are_a_grey_result_not_an_error(fake_api, make_scanner, message, text):
    fake_api["submit_status"] = 400
    fake_api["submit_body"] = {"message": message, "status": 400}
    scanner, _ = make_scanner(budget=DailyCounter(10))
    r = await scanner.scan("https://nope.example/")
    assert r.verdict is Verdict.UNKNOWN and text in r.details
    assert scanner.budget.count == 0 and fake_api["polls"] == 0


@pytest.mark.parametrize("status, text", [(401, "set up right"), (403, "set up right"), (500, "HTTP 500")])
async def test_submit_errors(fake_api, make_scanner, status, text):
    fake_api["submit_status"] = status
    fake_api["submit_body"] = {}
    scanner, _ = make_scanner()
    with pytest.raises(ScanError, match=text):
        await scanner.scan("https://a.example/")


async def test_429_pauses_submissions(fake_api, make_scanner):
    fake_api["submit_status"] = 429
    fake_api["submit_headers"] = {"X-Rate-Limit-Reset-After": "30"}
    scanner, t = make_scanner()
    with pytest.raises(ScanError, match="limit reached"):
        await scanner.scan("https://a.example/")
    with pytest.raises(ScanError, match="limit reached"):
        await scanner.scan("https://a.example/")
    assert len(fake_api["submits"]) == 1  # the second one never left the bot
    t.now = 31
    fake_api["submit_status"], fake_api["results"] = 200, [(200, CLEAN)]
    assert (await scanner.scan("https://a.example/")).verdict is Verdict.SAFE


async def test_removed_scan(fake_api, make_scanner):
    fake_api["results"] = [(410, {})]
    scanner, _ = make_scanner()
    with pytest.raises(ScanError, match="removed"):
        await scanner.scan("https://a.example/")


async def test_daily_budget(fake_api, make_scanner):
    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner(budget=DailyCounter(1))
    await scanner.scan("https://a.example/")
    with pytest.raises(ScanError, match="limit reached for today"):
        await scanner.scan("https://b.example/")
    assert len(fake_api["submits"]) == 1


async def test_connection_error(make_scanner):
    original = urlscan.SUBMIT_ENDPOINT, urlscan.SEARCH_ENDPOINT
    # Nothing listens on port 9: the search fails quietly, then the submit fails loudly.
    urlscan.SUBMIT_ENDPOINT = "http://127.0.0.1:9/api/v1/scan"
    urlscan.SEARCH_ENDPOINT = "http://127.0.0.1:9/api/v1/search"
    try:
        scanner, _ = make_scanner()
        with pytest.raises(ScanError, match="Couldn't reach urlscan.io"):
            await scanner.scan("https://a.example/")
    finally:
        urlscan.SUBMIT_ENDPOINT, urlscan.SEARCH_ENDPOINT = original


def test_daily_counter_rolls_over():
    day = ["2026-12-12"]
    c = DailyCounter(1, today=lambda: day[0])
    assert c.available()
    recorded_on = c.record()
    assert not c.available()
    c.release(recorded_on)
    assert c.available()
    c.record()
    day[0] = "2026-12-13"
    assert c.available()
    c.record()
    c.release(recorded_on)  # yesterday's slot: today's count is untouched
    assert c.count == 1
    assert DailyCounter(0).available()  # 0 means no cap


def test_embed_shows_live_scan_field_without_screenshot():
    clean = parse_result("https://a.example/", UUID, CLEAN)
    embed = build_embed("https://a.example/", [clean], [], live_scan=True)
    assert embed.image is None and "live page scan" in embed.footer.text
    assert f"[More details](https://urlscan.io/result/{UUID}/)" in embed.fields[0].value


def test_five_links_fit_in_one_message():
    from urlchecker.scanners.safe_browsing import parse_response
    long_page = {"verdicts": PHISH["verdicts"], "page": dict(PHISH["page"], title="t" * 500, domain="d" * 200 + ".example")}
    url = "https://" + "a" * 2000 + ".example/"
    embeds = [
        # A link Safe Browsing flags never gets urlscan details, so the largest real case is
        # a clean Safe Browsing result plus a full urlscan result and an error.
        build_embed(url, [parse_response(url, {}), parse_result(url, UUID, long_page)],
                    ["Google Safe Browsing: Couldn't reach Google Safe Browsing. Try again in a moment."], live_scan=True)
        for _ in range(5)
    ]
    assert all(len(f.value) <= 1024 for e in embeds for f in e.fields)
    assert sum(len(e) for e in embeds) <= 6000


async def test_reuses_a_recent_flagged_scan_without_submitting(fake_api, make_scanner):
    fake_api["search_hits"] = [{"task": {"uuid": "older-clean"}}, {"task": {"uuid": UUID}}]
    fake_api["results"] = [(200, CLEAN), (200, PHISH)]
    scanner, t = make_scanner(budget=DailyCounter(10))
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.MALICIOUS and "Reused a scan from the last 24 hours that flagged this link." in r.details
    assert r.report_url.endswith(f"{UUID}/")
    assert fake_api["submits"] == [] and t.sleeps == [] and scanner.budget.count == 0
    headers, query = fake_api["searches"][0]
    assert headers["API-Key"] == "secret-key"
    assert query == {"q": 'task.url.keyword:"https://example.com/" AND date:>now-1440m', "size": "3"}


@pytest.mark.parametrize("tags", [[], ["urlchecker-bot"]])
async def test_clean_scans_are_never_reused(fake_api, make_scanner, tags):
    # Someone can get a page scanned while it looks harmless (even through this bot, which is
    # what the tag would mean), then swap in a phishing page, so a reused "clean" isn't trusted.
    fake_api["search_hits"] = [{"task": {"uuid": UUID, "tags": tags}}]
    fake_api["results"] = [(200, CLEAN), (200, PHISH)]
    scanner, _ = make_scanner()
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.MALICIOUS and "Reused" not in r.details
    assert len(fake_api["submits"]) == 1


@pytest.mark.parametrize("hours, text, minutes", [(1, "the last hour", 60), (0.25, "the last 15 minutes", 15)])
async def test_reuse_window(fake_api, make_scanner, hours, text, minutes):
    fake_api["search_hits"] = [{"task": {"uuid": UUID}}]
    fake_api["results"] = [(200, PHISH)]
    scanner, _ = make_scanner(reuse_hours=hours)
    r = await scanner.scan("https://example.com/")
    assert f"from {text} that flagged" in r.details
    assert fake_api["searches"][0][1]["q"].endswith(f"date:>now-{minutes}m")


async def test_daily_budget_holds_under_concurrency(fake_api, make_scanner):
    import asyncio
    fake_api["results"] = [(200, CLEAN), (200, CLEAN)]
    scanner, _ = make_scanner(budget=DailyCounter(1), reuse_hours=0)
    outcomes = await asyncio.gather(scanner.scan("https://a.example/"), scanner.scan("https://b.example/"),
                                    return_exceptions=True)
    assert len(fake_api["submits"]) == 1 and scanner.budget.count == 1
    assert sum(isinstance(o, ScanError) for o in outcomes) == 1


async def test_garbled_reply_is_a_friendly_error(fake_api, make_scanner):
    fake_api["submit_body"] = ["not", "a", "dict"]
    scanner, _ = make_scanner(budget=DailyCounter(5))
    with pytest.raises(ScanError, match="unexpected reply"):
        await scanner.scan("https://a.example/")
    assert scanner.budget.count == 1  # urlscan answered 200, so the scan may have used quota


def test_safe_result_lists_no_threats():
    data = {"verdicts": {"overall": {"malicious": False, "categories": []}, "urlscan": {"categories": ["phishing"]}}}
    assert parse_result("https://a.example/", UUID, data).threats == []


async def test_search_escapes_quotes(fake_api, make_scanner):
    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner()
    await scanner.scan('https://a.example/?q="x"')
    assert 'task.url.keyword:"https://a.example/?q=\\"x\\""' in fake_api["searches"][0][1]["q"]


@pytest.mark.parametrize("status, hits, result", [
    (500, [], None),                                   # search broken
    (200, [{"task": {}}], None),                       # hit without an id
    (200, [{"task": {"uuid": UUID}}], (404, {})),      # hit whose result is gone
])
async def test_search_problems_fall_back_to_a_fresh_scan(fake_api, make_scanner, status, hits, result):
    fake_api["search_status"], fake_api["search_hits"] = status, hits
    fake_api["results"] = ([result] if result else []) + [(200, CLEAN)]
    scanner, _ = make_scanner()
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.SAFE and "Reused" not in r.details
    assert len(fake_api["submits"]) == 1


async def test_reuse_can_be_turned_off(fake_api, make_scanner):
    fake_api["search_hits"] = [{"task": {"uuid": UUID}}]
    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner(reuse_hours=0)
    await scanner.scan("https://example.com/")
    assert fake_api["searches"] == [] and len(fake_api["submits"]) == 1


async def test_result_rate_limit_waits_for_reset(fake_api, make_scanner):
    fake_api["results"] = [(429, {}), (200, CLEAN)]
    scanner, t = make_scanner(reuse_hours=0)
    await scanner.scan("https://example.com/")
    assert t.sleeps == [10.0, 60.0]  # no X-Rate-Limit-Reset-After header: wait a minute


def test_clean_live_results_are_not_cached():
    assert parse_result("https://a.example/", UUID, CLEAN).cache_seconds == 0
    assert parse_result("https://a.example/", UUID, PHISH).cache_seconds is None


async def test_no_search_while_paused(fake_api, make_scanner):
    fake_api["submit_status"] = 429
    scanner, _ = make_scanner()
    with pytest.raises(ScanError):
        await scanner.scan("https://a.example/")
    with pytest.raises(ScanError):
        await scanner.scan("https://a.example/")
    assert len(fake_api["searches"]) == 1  # the second scan didn't search during the pause


async def test_timeout_counts_from_the_start_of_the_scan(fake_api, make_scanner):
    scanner, t = make_scanner(timeout=30)
    t.now = 0
    real_reuse = scanner._reuse

    async def slow_reuse(url, deadline):
        t.now += 20  # a slow search uses up part of the time
        return await real_reuse(url, deadline)

    scanner._reuse = slow_reuse
    r = await scanner.scan("https://slow.example/")
    assert "taking a while" in r.details and t.now <= 30


def test_fit_to_message_trims_long_fields():
    from urlchecker.embeds import MESSAGE_LIMIT, fit_to_message
    long_page = {"verdicts": PHISH["verdicts"], "data": PHISH["data"],
                 "page": dict(PHISH["page"], title="t" * 500, domain="d" * 200 + ".example")}
    url = "https://" + "a" * 2000 + ".example/"
    result = parse_result(url, UUID, long_page)
    result.details += "".join("\n" + "x" * 60 for _ in range(4))
    embeds = fit_to_message([build_embed(url, [result], []) for _ in range(5)])
    assert sum(len(e) for e in embeds) <= MESSAGE_LIMIT
    value = embeds[0].fields[0].value
    assert value.startswith("⛔ urlscan.io flagged") and value.endswith(f"/result/{UUID}/)")


def test_fit_to_message_keeps_first_threat_bullet():
    from urlchecker.embeds import MESSAGE_LIMIT, fit_to_message
    url = "https://a.example/"
    result = parse_result(url, UUID, PHISH)
    result.threats = ["phishing", "malware"]
    result.details += "".join("\n" + "x" * 300 for _ in range(4))
    embeds = fit_to_message([build_embed(url, [result], []) for _ in range(5)])
    assert sum(len(e) for e in embeds) <= MESSAGE_LIMIT
    assert "• " in embeds[0].fields[0].value


def test_fit_to_message_shortens_long_descriptions():
    import discord
    from urlchecker.embeds import MESSAGE_LIMIT, fit_to_message
    embeds = fit_to_message([discord.Embed(description="d" * 2000) for _ in range(5)])
    assert sum(len(e) for e in embeds) <= MESSAGE_LIMIT
    assert len(embeds[0].description) == 300 and embeds[0].description.endswith("…")


def _result(verdict):
    from urlchecker.scanners import ScanResult
    return ScanResult("x", "https://a.example/", verdict)


def test_overall_verdict_unknown_does_not_undo_safe():
    from urlchecker.embeds import overall_verdict
    assert overall_verdict([_result(Verdict.SAFE), _result(Verdict.UNKNOWN)]) is Verdict.SAFE
    assert overall_verdict([_result(Verdict.UNKNOWN)]) is Verdict.UNKNOWN
    assert overall_verdict([_result(Verdict.SAFE), _result(Verdict.MALICIOUS)]) is Verdict.MALICIOUS


async def test_poll_retries_after_a_502(fake_api, make_scanner):
    fake_api["results"] = [(502, {}), (200, CLEAN)]
    scanner, _ = make_scanner(reuse_hours=0)
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.SAFE and fake_api["polls"] == 2


async def test_submit_reply_without_uuid_keeps_the_slot(fake_api, make_scanner):
    fake_api["submit_body"] = {}
    scanner, _ = make_scanner(budget=DailyCounter(5))
    with pytest.raises(ScanError, match="unexpected reply"):
        await scanner.scan("https://a.example/")
    assert scanner.budget.count == 1


async def test_failed_submit_releases_the_slot(fake_api, make_scanner):
    fake_api["submit_status"], fake_api["submit_body"] = 500, {}
    scanner, _ = make_scanner(budget=DailyCounter(5))
    with pytest.raises(ScanError, match="HTTP 500"):
        await scanner.scan("https://a.example/")
    assert scanner.budget.count == 0


def test_fit_to_message_cuts_when_trimming_lines_is_not_enough():
    import discord
    from urlchecker.embeds import fit_to_message
    embeds = []
    for _ in range(5):
        e = discord.Embed(title="t" * 200, description="d" * 500)
        for n in range(3):
            e.add_field(name=f"f{n}", value="v" * 1000, inline=False)
        embeds.append(e)
    assert sum(len(e) for e in embeds) > 6000
    assert sum(len(e) for e in fit_to_message(embeds)) <= 6000


async def test_reuse_is_skipped_when_the_budget_is_used_up(fake_api, make_scanner):
    fake_api["search_hits"] = [{"task": {"uuid": UUID}}]
    fake_api["results"] = [(200, PHISH)]
    scanner, _ = make_scanner(budget=DailyCounter(1))
    scanner.budget.record()
    with pytest.raises(ScanError, match="limit reached"):
        await scanner.scan("https://example.com/")
    assert fake_api["searches"] == [] and fake_api["submits"] == []


async def test_reuse_search_429_falls_back_to_a_fresh_scan(fake_api, make_scanner):
    fake_api["search_status"] = 429
    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner()
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.SAFE and "Reused" not in r.details
    assert len(fake_api["searches"]) == 1 and len(fake_api["submits"]) == 1
    assert scanner._paused_until == 0.0


async def test_reuse_result_fetch_429_falls_back_to_a_fresh_scan(fake_api, make_scanner):
    fake_api["search_hits"] = [{"task": {"uuid": "a"}}, {"task": {"uuid": UUID}}]
    fake_api["results"] = [(429, {}), (200, CLEAN)]
    scanner, _ = make_scanner()
    r = await scanner.scan("https://example.com/")
    assert r.verdict is Verdict.SAFE and "Reused" not in r.details
    assert len(fake_api["submits"]) == 1 and scanner._paused_until == 0.0


async def test_reuse_is_skipped_when_little_time_is_left(fake_api, make_scanner):
    fake_api["search_hits"] = [{"task": {"uuid": UUID}}]
    fake_api["results"] = [(200, PHISH)]
    scanner, _ = make_scanner(timeout=20, first_wait=25)
    r = await scanner.scan("https://example.com/")
    assert fake_api["searches"] == [] and "taking a while" in r.details and r.report_url.endswith(f"{UUID}/")
    assert fake_api["polls"] == 0


async def test_non_json_result_is_an_unexpected_reply(fake_api, make_scanner):
    async def html(request):
        return web.Response(text="<html>oops</html>", content_type="text/html")

    fake_api["results"] = [(200, CLEAN)]
    scanner, _ = make_scanner(reuse_hours=0)
    original = urlscan.RESULT_ENDPOINT
    app = web.Application()
    app.router.add_get("/api/v1/result/{uuid}/", html)
    from conftest import serve
    async with serve(app) as other:
        urlscan.RESULT_ENDPOINT = f"{other}/api/v1/result/{{uuid}}/"
        try:
            with pytest.raises(ScanError, match="unexpected reply"):
                await scanner.scan("https://a.example/")
        finally:
            urlscan.RESULT_ENDPOINT = original
