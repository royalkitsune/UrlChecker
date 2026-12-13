import asyncio

import pytest
from aiohttp import web

from urlchecker.expand import BlockedAddress, Expander, PublicOnlyResolver, is_public_ip, is_shortener
from tests.conftest import serve


def local_expander(port, **kw):
    # Treat the local test server as a "shortener"; the real bot never allows private addresses.
    return Expander(frozenset({"127.0.0.1"}), ports=(port,), allow_private=True, **kw)


def port_of(base):
    return int(base.rsplit(":", 1)[1])


def redirect_app(routes):
    """routes: path -> (status, location or None). Records the methods used."""
    seen = []

    async def handler(request):
        seen.append((request.method, request.path))
        status, location = routes.get(request.path, (404, None))
        if callable(status):
            return await status(request)
        headers = {"Location": location} if location else {}
        return web.Response(status=status, headers=headers)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    return app, seen


async def test_follows_chain_and_stops_at_non_shortener():
    routes = {}
    app, seen = redirect_app(routes)
    async with serve(app) as base:
        routes.update({"/a": (301, f"{base}/b"), "/b": (302, "/c"), "/c": (301, "https://phish.example/login?x=1")})
        exp = local_expander(port_of(base))
        result = await exp.expand(f"{base}/a")
        await exp.close()
    assert result.final == "https://phish.example/login?x=1"
    assert result.hops == [f"{base}/b", f"{base}/c", "https://phish.example/login?x=1"]
    assert result.expanded and result.problem is None
    # HEAD only, and the destination itself was never requested.
    assert seen == [("HEAD", "/a"), ("HEAD", "/b"), ("HEAD", "/c")]


async def test_falls_back_to_get_when_head_does_not_redirect():
    async def head_405(request):
        if request.method == "HEAD":
            return web.Response(status=405)
        return web.Response(status=301, headers={"Location": "https://dest.example/"})

    routes = {"/s": (head_405, None)}
    app, seen = redirect_app(routes)
    async with serve(app) as base:
        exp = local_expander(port_of(base))
        result = await exp.expand(f"{base}/s")
        await exp.close()
    assert result.final == "https://dest.example/"
    assert seen == [("HEAD", "/s"), ("GET", "/s")]


async def test_no_redirect_keeps_original():
    routes = {"/s": (200, None)}
    app, _ = redirect_app(routes)
    async with serve(app) as base:
        exp = local_expander(port_of(base))
        result = await exp.expand(f"{base}/s")
        await exp.close()
    assert result.final == f"{base}/s" and not result.expanded and result.problem is None


async def test_hop_limit():
    routes = {}
    app, seen = redirect_app(routes)
    async with serve(app) as base:
        for i in range(10):
            routes[f"/{i}"] = (301, f"{base}/{i + 1}")
        exp = local_expander(port_of(base), max_hops=3)
        result = await exp.expand(f"{base}/0")
        await exp.close()
    assert "more than 3 times" in result.problem
    assert result.final == f"{base}/3" and len(seen) == 3


async def test_loop_is_detected():
    routes = {}
    app, _ = redirect_app(routes)
    async with serve(app) as base:
        routes.update({"/a": (301, f"{base}/b"), "/b": (301, f"{base}/a")})
        exp = local_expander(port_of(base))
        result = await exp.expand(f"{base}/a")
        await exp.close()
    assert "loop" in result.problem


@pytest.mark.parametrize("location", ["javascript:alert(1)", "mailto:support@bank-help.example", "ftp://files.example/x"])
async def test_non_web_location(location):
    routes = {"/s": (301, location)}
    app, _ = redirect_app(routes)
    async with serve(app) as base:
        exp = local_expander(port_of(base))
        result = await exp.expand(f"{base}/s")
        await exp.close()
    assert "isn't a web address" in result.problem and not result.expanded


async def test_timeout():
    async def slow(request):
        await asyncio.sleep(2)
        return web.Response(status=301, headers={"Location": "https://x.example/"})

    routes = {"/s": (slow, None)}
    app, _ = redirect_app(routes)
    async with serve(app) as base:
        exp = local_expander(port_of(base), total_timeout=0.3)
        result = await exp.expand(f"{base}/s")
        await exp.close()
    assert "too long" in result.problem and not result.expanded


async def test_non_shorteners_are_never_requested():
    exp = Expander()
    for url in ["https://example.com/", "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                "http://bit.ly:8080/x", "http://localhost/"]:
        result = await exp.expand(url)
        assert result.final == url and result.problem is None
    assert exp._session is None  # nothing was ever opened


def test_is_shortener():
    assert is_shortener("bit.ly") and is_shortener("www.tinyurl.com") and is_shortener("BIT.LY.")
    assert not is_shortener("evilbit.ly") and not is_shortener("bit.ly.evil.com") and not is_shortener(None)


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "224.0.0.1", "not-an-ip",
])
def test_private_addresses_are_blocked(address):
    assert not is_public_ip(address)


@pytest.mark.parametrize("address", ["8.8.8.8", "67.199.248.10", "2606:4700::6810:84e5", "::ffff:8.8.8.8"])
def test_public_addresses_are_allowed(address):
    assert is_public_ip(address)


class FakeResolver:
    def __init__(self, hosts):
        self.hosts = hosts

    async def resolve(self, host, port=0, family=0):
        return [{"hostname": host, "host": h, "port": port, "family": family, "proto": 0, "flags": 0} for h in self.hosts]

    async def close(self):
        pass


async def test_resolver_drops_private_addresses():
    resolver = PublicOnlyResolver(FakeResolver(["10.0.0.1", "67.199.248.10"]))
    assert [r["host"] for r in await resolver.resolve("bit.ly", 443)] == ["67.199.248.10"]
    with pytest.raises(BlockedAddress):
        await PublicOnlyResolver(FakeResolver(["127.0.0.1", "169.254.169.254"])).resolve("bit.ly", 443)


async def test_blocked_address_is_reported_not_raised():
    exp = Expander(frozenset({"short.example"}))
    exp._get_session()  # build the real session, then swap in a resolver that only knows private IPs
    exp._session.connector._resolver = PublicOnlyResolver(FakeResolver(["127.0.0.1"]))
    result = await exp.expand("http://short.example/x")
    await exp.close()
    assert "no public address" in result.problem and not result.expanded


async def test_long_destination_and_spaces():
    routes = {"/long": (301, "https://dest.example/?q=" + "a" * 3000), "/space": (301, "https://dest.example/a b")}
    app, _ = redirect_app(routes)
    async with serve(app) as base:
        exp = local_expander(port_of(base))
        long_result = await exp.expand(f"{base}/long")
        space_result = await exp.expand(f"{base}/space")
        await exp.close()
    assert "too long to check" in long_result.problem
    assert space_result.final == "https://dest.example/a%20b" and space_result.problem is None
