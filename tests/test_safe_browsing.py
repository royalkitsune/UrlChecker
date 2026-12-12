import pytest
from aiohttp import web

from urlchecker.cog import run_scanners
from urlchecker.embeds import build_embed
from urlchecker.scanners import ScanError, ScanResult, Scanner, Verdict
from urlchecker.scanners import safe_browsing
from urlchecker.scanners.safe_browsing import SafeBrowsingScanner, build_request, parse_response


def test_build_request_contains_url():
    body = build_request("http://example.com/")
    assert body["threatInfo"]["threatEntries"] == [{"url": "http://example.com/"}]


def test_parse_clean():
    r = parse_response("http://example.com/", {})
    assert r.verdict is Verdict.SAFE and r.threats == []


def test_parse_match():
    payload = {"matches": [
        {"threatType": "SOCIAL_ENGINEERING", "threat": {"url": "http://bad/"}},
        {"threatType": "MALWARE", "threat": {"url": "http://bad/"}},
        {"threatType": "MALWARE", "threat": {"url": "http://bad/"}},
    ]}
    r = parse_response("http://bad/", payload)
    assert r.verdict is Verdict.MALICIOUS
    assert [t.split("]")[0] for t in r.threats] == ["[Suspected malware", "[Suspected phishing / deceptive site"]
    assert "Advisory provided by Google" in r.details


@pytest.fixture
async def fake_api():
    state = {"status": 200, "body": {}, "seen": []}

    async def handler(request):
        state["seen"].append((request.headers.get("X-Goog-Api-Key"), dict(request.query), await request.json()))
        return web.json_response(state["body"], status=state["status"])

    app = web.Application()
    app.router.add_post("/v4/threatMatches:find", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    original = safe_browsing.ENDPOINT
    safe_browsing.ENDPOINT = f"http://127.0.0.1:{port}/v4/threatMatches:find"
    yield state
    safe_browsing.ENDPOINT = original
    await runner.cleanup()


async def test_scan_sends_key_in_header(fake_api):
    fake_api["body"] = {"matches": [{"threatType": "MALWARE"}]}
    scanner = SafeBrowsingScanner("secret-key")
    try:
        result = await scanner.scan("http://bad.example/")
    finally:
        await scanner.close()
    assert result.verdict is Verdict.MALICIOUS
    key, query, body = fake_api["seen"][0]
    assert key == "secret-key" and "key" not in query
    assert body["threatInfo"]["threatEntries"][0]["url"] == "http://bad.example/"


@pytest.mark.parametrize("status, text", [(429, "quota"), (403, "API key"), (500, "HTTP 500")])
async def test_scan_errors(fake_api, status, text):
    fake_api["status"] = status
    scanner = SafeBrowsingScanner("k")
    try:
        with pytest.raises(ScanError, match=text):
            await scanner.scan("http://example.com/")
    finally:
        await scanner.close()


class Boom(Scanner):
    name = "Boom"

    async def scan(self, url):
        raise ScanError("down")


class Clean(Scanner):
    name = "Clean"

    async def scan(self, url):
        return ScanResult(self.name, url, Verdict.SAFE, details="ok")


async def test_one_backend_failing_keeps_others():
    results, errors = await run_scanners([Clean(), Boom()], "http://example.com/")
    assert [r.scanner for r in results] == ["Clean"]
    assert errors == ["Boom: down"]
    embed = build_embed("http://example.com/", results, errors)
    assert "No known threats" in embed.title
    assert "example[.]com" in embed.description
