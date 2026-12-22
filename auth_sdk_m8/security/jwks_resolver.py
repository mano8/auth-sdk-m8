"""JWKS-backed KeyResolver with in-memory caching and fetch hardening."""

import json
import logging
import threading
import time
import urllib.error
import urllib.request
from email.message import Message
from typing import IO, Optional
from urllib.parse import urlparse

from pydantic import SecretStr

from auth_sdk_m8.schemas.auth import TokenSecret

_logger = logging.getLogger(__name__)

# Minimum seconds between JWKS fetch attempts.  Acts as a negative-cache TTL:
# when the auth server is down or a kid is simply absent, concurrent requests
# all hit this gate and back off together instead of hammering the endpoint.
_MIN_REFRESH_INTERVAL: float = 10.0

# Hard ceiling on the JWKS response body.  A legitimate key set is a few KB even
# with many keys; this cap bounds memory use so a compromised, misconfigured, or
# oversized endpoint cannot exhaust memory via an unbounded read.
_MAX_JWKS_BYTES: int = 1024 * 1024  # 1 MiB


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every HTTP redirect instead of following it.

    ``urllib.request.urlopen`` follows redirects across schemes, so an
    ``https://`` JWKS URI answering ``302 Location: http://…`` would be fetched
    in clear text, where the key set can be swapped in transit.  A JWKS
    endpoint has no reason to redirect: the configured URI must serve the keys
    itself.  The ``Location`` value is not echoed into the error, so a hostile
    endpoint cannot inject text into the logs.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"JWKS endpoint answered with a {code} redirect; redirects are refused",
            headers,
            fp,
        )


# One opener for every resolver: the default handlers, with redirects refused.
_OPENER: urllib.request.OpenerDirector = urllib.request.build_opener(_RefuseRedirects)


class JwksKeyResolver:
    """Resolve RS256/ES256 signing keys from a remote JWKS endpoint.

    Keys are cached in memory for *cache_ttl* seconds.  When an unknown
    ``kid`` is encountered the cache is refreshed once before raising
    ``LookupError`` — this supports zero-downtime key rotation without
    requiring a service restart.

    Fetch hardening:

    * **Throttling** — at most one fetch per ``_MIN_REFRESH_INTERVAL`` seconds,
      even under concurrent load.  A ``threading.Lock`` serialises callers so
      only the first thread fetches; the rest reuse the result.
    * **Negative cache** — failed fetches are rate-limited by the same
      interval, preventing a storm of retries when the auth server is down.
    * **Stale-cache fallback** — if a fetch fails but cached keys exist, the
      stale cache is served and a warning is logged.  Requests only fail when
      there is no cache at all.
    * **No redirects** — a redirect is refused, never followed, so an
      ``https://`` URI can never be downgraded to ``http://`` mid-fetch.
    * **Signature-failure escalation** — ``refresh`` re-fetches for a ``kid``
      that is already cached, covering the case where the key changed but the
      ``kid`` did not.  It shares the throttle above, so this path cannot be
      driven into a fetch storm by forged signatures.

    Args:
        jwks_uri: Full URL of the JWKS endpoint
            (e.g. ``https://auth.example.com/user/.well-known/jwks.json``).
        algorithm: JWT algorithm expected for every key in this set.
        cache_ttl: Seconds before the cache is considered stale.
        allow_insecure: Accept a plain ``http://`` URI.  Off by default, so the
            resolver is safe on its own; ``build_access_validator`` turns it on
            only where ``config_health.internal_http_allowed`` allows internal
            HTTP (``local`` / ``development``, a single-label service name,
            ``localhost`` or loopback, or ``ALLOW_INTERNAL_HTTP=true``).

    Raises:
        ValueError: The URI is not ``http``/``https``, or is ``http`` without
            ``allow_insecure=True``.
    """

    def __init__(
        self,
        jwks_uri: str,
        algorithm: str = "RS256",
        cache_ttl: int = 300,
        *,
        allow_insecure: bool = False,
    ) -> None:
        parsed = urlparse(jwks_uri)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(
                f"JWKS URI must use http or https scheme, got: {jwks_uri!r}"
            )
        if parsed.scheme == "http" and not allow_insecure:
            raise ValueError(
                f"JWKS URI uses plain http, got: {jwks_uri!r}. Use https, or pass "
                "allow_insecure=True for a trusted internal network."
            )
        self._jwks_uri = jwks_uri
        self._algorithm = algorithm
        self._cache_ttl = cache_ttl
        self._cache: dict[Optional[str], TokenSecret] = {}
        self._cache_expires_at: float = 0.0
        self._lock = threading.Lock()
        self._last_refresh_attempt: float = 0.0

    # ── KeyResolver protocol ──────────────────────────────────────────────────

    def resolve(self, kid: Optional[str]) -> TokenSecret:
        """Return the ``TokenSecret`` for *kid*, refreshing the cache if needed.

        Raises:
            LookupError: No matching key after a cache refresh.
        """
        now = time.monotonic()
        if now >= self._cache_expires_at:
            self._guarded_refresh()
            return self._get_or_raise(kid)

        if kid not in self._cache:
            # Unknown kid — try a one-shot refresh before failing.
            self._guarded_refresh()

        return self._get_or_raise(kid)

    def refresh(self, kid: Optional[str]) -> Optional[TokenSecret]:
        """Force one throttled refresh and return the current key for *kid*.

        ``resolve`` refreshes early only when the ``kid`` is *unknown*.  When
        the key material behind a **known** ``kid`` is replaced — a re-issued
        key under a reused ``ACCESS_KEY_ID``, or an unbound label that never
        named its key — the cached entry stays lookup-valid while every
        signature made with the new key fails, for up to ``cache_ttl`` seconds
        (longer under the stale-cache fallback).  ``TokenValidator`` calls this
        after such a failure so recovery takes one ``_MIN_REFRESH_INTERVAL``
        instead of one TTL.

        The trigger is attacker-supplied — anyone can present a token with a
        real ``kid`` and a forged signature — so the fetch goes through exactly
        the same throttle and lock as every other refresh.  A flood of invalid
        signatures therefore costs at most one fetch per interval, the same
        ceiling that already applies to a flood of unknown ``kid``s.

        Args:
            kid: The ``kid`` whose key material is suspect.

        Returns:
            The key now cached for *kid*, or ``None`` when the refresh was
            throttled away or *kid* is absent from the refreshed key set.
        """
        before = self._last_refresh_attempt
        self._guarded_refresh()
        if self._last_refresh_attempt == before:
            return None  # Throttled — no new material to offer.
        return self._cache.get(kid)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _guarded_refresh(self) -> None:
        """Throttled, lock-serialised refresh — at most one fetch per interval.

        Fast path: if another thread refreshed within ``_MIN_REFRESH_INTERVAL``
        seconds, skip the fetch entirely and let the caller use the current
        cache (which may be stale but is always better than a request storm).
        """
        now = time.monotonic()
        if now - self._last_refresh_attempt < _MIN_REFRESH_INTERVAL:
            return  # Rate-limited — reuse existing cache.

        with self._lock:
            # Re-check under the lock: a concurrent thread may have fetched
            # while we were waiting to acquire it.
            now = time.monotonic()
            if now - self._last_refresh_attempt < _MIN_REFRESH_INTERVAL:
                return
            self._last_refresh_attempt = now
            self._refresh()

    def _get_or_raise(self, kid: Optional[str]) -> TokenSecret:
        try:
            return self._cache[kid]
        except KeyError:
            raise LookupError(
                f"No key with kid={kid!r} found in JWKS at {self._jwks_uri}"
            )

    def _refresh(self) -> None:
        """Fetch the JWKS endpoint and rebuild the in-memory cache.

        On fetch failure, serves the existing stale cache when available so
        that a transient auth-server outage does not immediately break
        validation.  Raises when there is no cached data at all.
        """
        try:
            keys = self._fetch_jwks()
        except Exception as exc:
            if self._cache:
                _logger.warning(
                    "JWKS refresh failed (%s); serving stale cache "
                    "until next attempt in %.0fs.",
                    exc,
                    _MIN_REFRESH_INTERVAL,
                )
                return
            raise

        new_cache: dict[Optional[str], TokenSecret] = {}
        for jwk in keys:
            if jwk.get("use", "sig") != "sig":
                continue
            pem = self._jwk_to_pem(jwk)
            new_cache[jwk.get("kid")] = TokenSecret(
                secret_key=SecretStr(pem),
                algorithm=self._algorithm,  # type: ignore[arg-type]
            )
        self._cache = new_cache
        self._cache_expires_at = time.monotonic() + self._cache_ttl

    def _fetch_jwks(self) -> list[dict]:
        """Download and parse the JWKS JSON document.

        The read is capped at ``_MAX_JWKS_BYTES`` so a compromised or oversized
        endpoint cannot exhaust memory.  We read one byte past the cap and reject
        the response if it is reached, rather than silently truncating into a
        malformed JSON parse.  Redirects are refused (``_RefuseRedirects``).
        """
        with _OPENER.open(self._jwks_uri, timeout=5) as resp:  # noqa: S310  # nosec B310 - scheme validated in __init__, redirects refused
            raw = resp.read(_MAX_JWKS_BYTES + 1)
        if len(raw) > _MAX_JWKS_BYTES:
            raise ValueError(
                f"JWKS response from {self._jwks_uri} exceeds "
                f"{_MAX_JWKS_BYTES} byte cap"
            )
        body = json.loads(raw)
        return body.get("keys", [])

    @staticmethod
    def _jwk_to_pem(jwk: dict) -> str:
        """Convert a JWK dict to a PEM-encoded public key string."""
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            Encoding,
            PublicFormat,
        )
        from jwt.algorithms import ECAlgorithm, RSAAlgorithm  # noqa: PLC0415

        kty = jwk.get("kty", "RSA")
        alg_cls = ECAlgorithm if kty == "EC" else RSAAlgorithm
        key_obj = alg_cls.from_jwk(json.dumps(jwk))
        return key_obj.public_bytes(  # type: ignore[union-attr]
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()
