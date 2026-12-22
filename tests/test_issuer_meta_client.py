"""Tests for the issuer /meta URL derivation, parser and fetch."""

import json
import time

import anyio
import httpx
import pytest

from auth_sdk_m8.issuer import (
    IssuerFetchError,
    IssuerMetaObservation,
    derive_issuer_meta_url,
    fetch_issuer_meta,
    meta_client,
    parse_issuer_meta,
)
from auth_sdk_m8.issuer.meta_client import MAX_META_BYTES

pytestmark = pytest.mark.anyio

META_URL = "http://issuer.internal:8000/p/meta"
GOOD = {
    "service": "issuer-under-test",
    "version": "1.5.0",
    "api_version": "v1",
    "contract": {"name": "issuer-under-test", "version": "1.0", "range": "^1"},
}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


# ── derive_issuer_meta_url ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("jwks_uri", "meta_url"),
    [
        (
            "http://auth_user_service:8000/user/.well-known/jwks.json",
            "http://auth_user_service:8000/user/meta",
        ),
        (
            "https://auth.example.com/.well-known/jwks.json",
            "https://auth.example.com/meta",
        ),
        (
            "https://auth.example.com/a/b/.well-known/jwks.json",
            "https://auth.example.com/a/b/meta",
        ),
    ],
)
def test_derive_meta_url(jwks_uri: str, meta_url: str) -> None:
    assert derive_issuer_meta_url(jwks_uri) == meta_url


@pytest.mark.parametrize(
    ("jwks_uri", "match"),
    [
        ("ftp://auth/.well-known/jwks.json", "absolute http"),
        ("/user/.well-known/jwks.json", "absolute http"),
        ("https://auth.example.com/user/jwks", "must end with"),
        ("https://auth.example.com/user/.well-known/jwks.json/", "must end with"),
        ("https://auth.example.com/.well-known/jwks.json?x=1", "query or fragment"),
        ("https://auth.example.com/.well-known/jwks.json#k", "query or fragment"),
        ("https://u:p@auth.example.com/.well-known/jwks.json", "credentials"),
    ],
)
def test_derive_meta_url_refuses(jwks_uri: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        derive_issuer_meta_url(jwks_uri)


# ── parse_issuer_meta ────────────────────────────────────────────────────────


def _body(document: object) -> bytes:
    return json.dumps(document).encode()


def test_parse_valid_document() -> None:
    result = parse_issuer_meta(200, _body(GOOD))
    assert result == IssuerMetaObservation(
        "issuer-under-test", "issuer-under-test", "1.5.0"
    )


@pytest.mark.parametrize("version", [None, "", 15, ["1.5.0"]])
def test_parse_keeps_an_unusable_version_as_none(version: object) -> None:
    document = {**GOOD, "version": version}
    result = parse_issuer_meta(200, _body(document))
    assert isinstance(result, IssuerMetaObservation)
    assert result.version is None


def test_parse_missing_version_is_none() -> None:
    document = {k: v for k, v in GOOD.items() if k != "version"}
    result = parse_issuer_meta(200, _body(document))
    assert isinstance(result, IssuerMetaObservation) and result.version is None


@pytest.mark.parametrize("status", [502, 503, 504])
def test_parse_retryable_statuses_are_unreachable(status: int) -> None:
    result = parse_issuer_meta(status, b"")
    assert isinstance(result, IssuerFetchError)
    assert (result.code, result.retryable) == ("issuer-unreachable", True)


@pytest.mark.parametrize("status", [301, 302, 307, 400, 401, 404, 500])
def test_parse_other_statuses_are_invalid(status: int) -> None:
    result = parse_issuer_meta(status, _body(GOOD))
    assert isinstance(result, IssuerFetchError)
    assert (result.code, result.retryable) == ("issuer-meta-invalid", False)


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"\xff\xfe\x00",
        b"[1, 2]",
        _body({**GOOD, "service": ""}),
        _body({**GOOD, "service": 7}),
        _body({k: v for k, v in GOOD.items() if k != "service"}),
        _body({**GOOD, "contract": "flat-string"}),
        _body({**GOOD, "contract": {"name": ""}}),
        _body({**GOOD, "contract": {}}),
        b" " * (MAX_META_BYTES + 1),
    ],
)
def test_parse_malformed_bodies_are_invalid(body: bytes) -> None:
    result = parse_issuer_meta(200, body)
    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"


def test_parse_deeply_nested_body_is_invalid() -> None:
    """JSON nested 60000 deep, under the byte cap, is a verdict, never a crash.

    Python 3.12 and 3.13 decode it into a RecursionError; 3.14 reports a
    decode error. Both are issuer-meta-invalid.
    """
    result = parse_issuer_meta(200, b"[" * 60000)
    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"
    assert not result.retryable


def test_parse_recursion_error_is_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    """A RecursionError from the decoder is mapped explicitly, on every Python."""

    def nested(_body: bytes) -> object:
        raise RecursionError

    monkeypatch.setattr(meta_client.json, "loads", nested)
    result = parse_issuer_meta(200, b"{}")
    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"
    assert result.reason == "issuer /meta body is nested too deeply"


# ── fetch_issuer_meta over a stub transport ──────────────────────────────────


class _NetworkStream(httpx.AsyncByteStream):
    """A body that arrives in chunks, as from a socket (not pre-read)."""

    def __init__(self, data: bytes, chunk: int = 4096) -> None:
        self.data = data
        self.chunk = chunk
        self.sent = 0

    async def __aiter__(self):  # type: ignore[override]
        for start in range(0, len(self.data), self.chunk):
            self.sent += len(self.data[start : start + self.chunk])
            yield self.data[start : start + self.chunk]


class _TrickleStream(httpx.AsyncByteStream):
    """A body that sends one byte, then waits, forever."""

    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self):  # type: ignore[override]
        while True:
            yield b" "
            await anyio.sleep(0.05)

    async def aclose(self) -> None:
        await anyio.sleep(0)  # a real close awaits the transport: cancellable
        self.closed = True


def _client(handler: httpx.MockTransport, **kwargs: object) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=handler, **kwargs)  # type: ignore[arg-type]


async def test_fetch_returns_observation_and_sends_the_right_request() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=GOOD)

    async with _client(
        httpx.MockTransport(handler),
        headers={"Authorization": "Bearer leaked", "X-Trace": "kept"},
        cookies={"session": "leaked"},
        auth=("user", "leaked"),
    ) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=2.5)

    assert isinstance(result, IssuerMetaObservation)
    (request,) = seen
    assert request.method == "GET" and str(request.url) == META_URL
    assert request.headers["accept"] == "application/json"
    assert request.headers["accept-encoding"] == "identity"
    assert request.headers["cache-control"] == "no-cache"
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers
    assert request.headers["x-trace"] == "kept"
    assert request.extensions["timeout"]["read"] == 2.5


async def test_fetch_never_follows_a_redirect() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == "/p/meta":
            return httpx.Response(301, headers={"Location": "http://elsewhere/meta"})
        return httpx.Response(200, json=GOOD)

    async with _client(httpx.MockTransport(handler), follow_redirects=True) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)

    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"
    assert seen == ["/p/meta"]


async def test_fetch_stops_reading_a_streamed_body_past_the_cap() -> None:
    stream = _NetworkStream(b"{" + b" " * (16 * MAX_META_BYTES) + b"}")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream)

    async with _client(httpx.MockTransport(handler)) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)

    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"
    assert "exceeds" in result.reason
    assert stream.sent <= MAX_META_BYTES + stream.chunk  # stopped early


async def test_fetch_reads_a_streamed_document() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_NetworkStream(_body(GOOD), chunk=16))

    async with _client(httpx.MockTransport(handler)) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)

    assert isinstance(result, IssuerMetaObservation)


async def test_fetch_caps_a_pre_read_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{" + b" " * (4 * MAX_META_BYTES) + b"}")

    async with _client(httpx.MockTransport(handler)) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)

    assert isinstance(result, IssuerFetchError)
    assert result.code == "issuer-meta-invalid"
    assert "exceeds" in result.reason


@pytest.mark.parametrize("status", [502, 503, 504])
async def test_fetch_retryable_status(status: int) -> None:
    async with _client(httpx.MockTransport(lambda r: httpx.Response(status))) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)
    assert isinstance(result, IssuerFetchError) and result.retryable


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (httpx.ConnectTimeout("t"), "issuer-unreachable"),
        (httpx.ReadTimeout("t"), "issuer-unreachable"),
        (httpx.ConnectError("refused"), "issuer-unreachable"),
        (httpx.RemoteProtocolError("bad"), "issuer-unreachable"),
        (httpx.DecodingError("gzip"), "issuer-meta-invalid"),
    ],
)
async def test_fetch_classifies_transport_failures(exc: Exception, code: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    async with _client(httpx.MockTransport(handler)) as client:
        result = await fetch_issuer_meta(META_URL, client=client, timeout=1)

    assert isinstance(result, IssuerFetchError)
    assert result.code == code
    assert "\n" not in result.reason


async def test_fetch_bounds_a_trickled_body_in_wall_clock_time() -> None:
    """A body that never ends is unreachable once the attempt timeout passes.

    httpx's own timeout applies per read, so it never trips on a trickle; the
    attempt as a whole is bounded, and the response is still closed.
    """
    stream = _TrickleStream()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream)

    start = time.monotonic()
    with anyio.fail_after(5):  # a regression fails here instead of hanging
        async with _client(httpx.MockTransport(handler)) as client:
            result = await fetch_issuer_meta(META_URL, client=client, timeout=0.3)
    elapsed = time.monotonic() - start

    assert isinstance(result, IssuerFetchError)
    assert (result.code, result.retryable) == ("issuer-unreachable", True)
    assert result.reason == "issuer /meta request exceeded 0.3 s"
    assert 0.25 <= elapsed < 2.0
    assert stream.closed
