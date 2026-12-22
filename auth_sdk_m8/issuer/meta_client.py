"""Issuer ``/meta`` URL derivation, parsing and one explicit fetch.

* :func:`derive_issuer_meta_url` turns a ``JWKS_URI`` into the issuer's
  ``/meta`` URL. There is no separate setting: the URL inherits the JWKS
  URI's host and scheme, and therefore whatever ``http``/``https`` policy
  already validated that URI.
* :func:`parse_issuer_meta` is pure: it classifies an HTTP status and body
  into an :class:`~auth_sdk_m8.issuer.compatibility.IssuerMetaObservation` or
  an :class:`~auth_sdk_m8.issuer.compatibility.IssuerFetchError`.
* :func:`fetch_issuer_meta` performs **one** GET with a client the caller
  owns. It never builds a client, never retries (the retry policy is the
  caller's), and nothing in the SDK calls it implicitly.

Requires the ``issuer`` extra:  ``pip install "auth-sdk-m8[issuer]"``.
"""

from __future__ import annotations

import json
from typing import Final, TypeGuard, Union
from urllib.parse import urlsplit, urlunsplit

import anyio
import httpx

from auth_sdk_m8.issuer.compatibility import (
    ISSUER_META_INVALID,
    ISSUER_UNREACHABLE,
    IssuerFetchError,
    IssuerMetaObservation,
)

#: Path suffix every issuer serves its JWKS under, after its API prefix.
JWKS_PATH_SUFFIX: Final = "/.well-known/jwks.json"
#: Path of the metadata document under the same API prefix.
META_PATH: Final = "/meta"
#: Body cap for ``/meta``; a real document is a few hundred bytes.
MAX_META_BYTES: Final = 64 * 1024
#: Statuses that mean "not answering yet" and may be retried.
RETRYABLE_STATUSES: Final = frozenset({502, 503, 504})
#: Seconds allowed to close a response once the attempt ends, even when the
#: attempt was cut short, so its connection is released.
_CLOSE_GRACE_SECONDS: Final = 1.0
#: Request headers removed even when the caller's client sets them.
_CREDENTIAL_HEADERS: Final = ("authorization", "cookie", "proxy-authorization")

IssuerMetaResult = Union[IssuerMetaObservation, IssuerFetchError]


def derive_issuer_meta_url(jwks_uri: str) -> str:
    """Return the issuer's ``/meta`` URL for *jwks_uri*.

    ``{base}/.well-known/jwks.json`` becomes ``{base}/meta``. Query,
    fragment and credentials are refused rather than carried over.

    Args:
        jwks_uri: The consumer's ``JWKS_URI``.

    Returns:
        The absolute ``/meta`` URL on the same scheme, host and prefix.

    Raises:
        ValueError: *jwks_uri* is not an absolute ``http``/``https`` URL
            ending in ``/.well-known/jwks.json``, or carries a query, a
            fragment or user info.
    """
    parts = urlsplit(jwks_uri)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("JWKS_URI must be an absolute http or https URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("JWKS_URI must not carry credentials")
    if parts.query or parts.fragment:
        raise ValueError("JWKS_URI must not carry a query or fragment")
    if not parts.path.endswith(JWKS_PATH_SUFFIX):
        raise ValueError(f"JWKS_URI must end with {JWKS_PATH_SUFFIX!r}")
    base = parts.path[: -len(JWKS_PATH_SUFFIX)].rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, base + META_PATH, "", ""))


def _invalid(reason: str) -> IssuerFetchError:
    return IssuerFetchError(code=ISSUER_META_INVALID, retryable=False, reason=reason)


def _unreachable(reason: str) -> IssuerFetchError:
    return IssuerFetchError(code=ISSUER_UNREACHABLE, retryable=True, reason=reason)


def parse_issuer_meta(status_code: int, body: bytes) -> IssuerMetaResult:
    """Classify one ``/meta`` answer.

    * 502, 503, 504: ``issuer-unreachable`` (retryable).
    * Any other non-200, redirects included: ``issuer-meta-invalid``.
    * 200 with a body over the cap, not JSON, not an object, or without a
      non-empty string ``service`` and ``contract.name``:
      ``issuer-meta-invalid``.
    * Otherwise an observation. A missing, empty or non-string ``version``
      is kept as ``None``; the verdict reports it as
      ``issuer-meta-version-missing``.

    Args:
        status_code: The HTTP status.
        body: The response body (already capped by the caller or not).

    Returns:
        An ``IssuerMetaObservation`` or an ``IssuerFetchError``.
    """
    if status_code in RETRYABLE_STATUSES:
        return _unreachable(f"issuer /meta answered HTTP {status_code}")
    if status_code != 200:
        return _invalid(f"issuer /meta answered HTTP {status_code}")
    if len(body) > MAX_META_BYTES:
        return _invalid(f"issuer /meta body exceeds {MAX_META_BYTES} bytes")
    return _parse_document(body)


def _non_empty_str(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value)


def _parse_document(body: bytes) -> IssuerMetaResult:
    """Read the identity fields of a ``/meta`` body (status already 200)."""
    try:
        document: object = json.loads(body)
    except ValueError:  # JSONDecodeError and UnicodeDecodeError
        return _invalid("issuer /meta body is not JSON")
    except RecursionError:  # nesting past the decoder's limit (3.12, 3.13)
        return _invalid("issuer /meta body is nested too deeply")
    if not isinstance(document, dict):
        return _invalid("issuer /meta body is not a JSON object")
    service = document.get("service")
    contract = document.get("contract")
    contract_name = contract.get("name") if isinstance(contract, dict) else None
    if not _non_empty_str(service):
        return _invalid("issuer /meta has no service")
    if not _non_empty_str(contract_name):
        return _invalid("issuer /meta has no contract.name")
    version = document.get("version")
    return IssuerMetaObservation(
        service=service,
        contract_name=contract_name,
        version=version if _non_empty_str(version) else None,
    )


async def _read_capped(response: httpx.Response) -> bytes:
    """Read at most ``MAX_META_BYTES + 1`` raw bytes of *response*.

    A network transport streams the body, so reading stops one byte past the
    cap. A transport that hands back an already-read response (an in-process
    or mock transport) is sliced to the same bound.
    """
    if response.is_stream_consumed:
        return response.content[: MAX_META_BYTES + 1]
    body = bytearray()
    async for chunk in response.aiter_raw():
        body.extend(chunk)
        if len(body) > MAX_META_BYTES:
            break
    return bytes(body)


async def fetch_issuer_meta(
    url: str,
    *,
    client: httpx.AsyncClient,
    timeout: float,
) -> IssuerMetaResult:
    """GET *url* once and classify the answer.

    The request never follows a redirect (a 3xx is ``issuer-meta-invalid``),
    reads at most ``MAX_META_BYTES + 1`` raw bytes, sends ``Accept:
    application/json``, ``Accept-Encoding: identity`` (the cap applies to
    what the wire carries, so a compressed body cannot expand past it; a
    compressed answer fails as not JSON) and ``Cache-Control: no-cache``,
    and sends no
    credentials: client auth is disabled and any ``Authorization``,
    ``Cookie`` or ``Proxy-Authorization`` header is removed. Proxy handling
    is the client's (``trust_env``), as the JWKS fetch follows the process
    proxy environment.

    Args:
        url: The ``/meta`` URL, normally from :func:`derive_issuer_meta_url`.
        client: An ``httpx.AsyncClient`` the caller owns and closes.
        timeout: Seconds allowed for this attempt, in wall-clock time from
            the request to the last byte read. httpx also applies it to each
            connect, read, write and pool wait; the overall bound is what
            stops a body trickled one byte at a time.

    Returns:
        An ``IssuerMetaObservation``, or an ``IssuerFetchError``:
        ``issuer-unreachable`` for a transport error or timeout,
        ``issuer-meta-invalid`` for anything else that is not a valid
        document.
    """
    request = client.build_request(
        "GET",
        url,
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Cache-Control": "no-cache",
        },
        timeout=timeout,
    )
    for header in _CREDENTIAL_HEADERS:
        request.headers.pop(header, None)
    try:
        with anyio.fail_after(timeout):
            response = await client.send(
                request, auth=None, follow_redirects=False, stream=True
            )
            try:
                body = await _read_capped(response)
            finally:
                with anyio.move_on_after(_CLOSE_GRACE_SECONDS, shield=True):
                    await response.aclose()
    except TimeoutError:
        return _unreachable(f"issuer /meta request exceeded {timeout:g} s")
    except httpx.TimeoutException:
        return _unreachable("issuer /meta request timed out")
    except httpx.TransportError as exc:
        return _unreachable(f"issuer /meta transport error: {type(exc).__name__}")
    except httpx.HTTPError as exc:
        return _invalid(f"issuer /meta request failed: {type(exc).__name__}")
    return parse_issuer_meta(response.status_code, body)
