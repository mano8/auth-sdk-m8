"""Factory for building a TokenValidator from service settings."""

from typing import Any, Optional

from pydantic import SecretStr

from auth_sdk_m8.schemas.auth import ASYMMETRIC_ALGORITHMS, TokenAlgorithm, TokenSecret
from auth_sdk_m8.security.hooks import ValidationHooks
from auth_sdk_m8.security.token_validator import TokenValidator
from auth_sdk_m8.security.validation import TokenValidationConfig


def _validation_config(settings: Any, algo: str) -> TokenValidationConfig:
    issuer: Optional[str] = getattr(settings, "TOKEN_ISSUER", None) or None
    audience: Optional[str] = getattr(settings, "TOKEN_AUDIENCE", None) or None
    strict: bool = bool(getattr(settings, "TOKEN_STRICT_VALIDATION", True))
    if strict:
        # Secure-by-default: enforce iss/aud binding.  CommonSettings guarantees
        # both values are present at boot when strict is on; an empty value here
        # (duck-typed settings) trips TokenValidationConfig's own dependency
        # check, which fails closed with a clear message.
        return TokenValidationConfig.strict(
            issuer=issuer or "",
            audience=audience or "",
            allowed_algorithms=[algo],
        )
    # Documented opt-out: permissive profile — iss/aud enforced only when set.
    return TokenValidationConfig(
        allowed_algorithms=[algo],
        issuer=issuer,
        audience=audience,
        require_iss=bool(issuer),
        require_aud=bool(audience),
    )


def _jwks_resolver(settings: Any, jwks_uri: str, algo: str) -> Any:
    from auth_sdk_m8.core.config_health import internal_http_allowed
    from auth_sdk_m8.security.jwks_resolver import JwksKeyResolver

    cache_ttl: int = getattr(settings, "JWKS_CACHE_TTL_SECONDS", 300)
    return JwksKeyResolver(
        jwks_uri,
        algorithm=algo,
        cache_ttl=cache_ttl,
        allow_insecure=internal_http_allowed(
            settings, getattr(settings, "ENVIRONMENT", "local"), url=jwks_uri
        ),
    )


def _static_secret(settings: Any, algo: TokenAlgorithm) -> TokenSecret:
    if algo in ASYMMETRIC_ALGORITHMS:
        return TokenSecret(
            secret_key=SecretStr(settings.ACCESS_PUBLIC_KEY or ""),
            algorithm=algo,
        )
    return TokenSecret(
        secret_key=settings.ACCESS_SECRET_KEY,
        algorithm=algo,
    )


def build_access_validator(
    settings: Any,
    hooks: Optional[ValidationHooks] = None,
) -> TokenValidator:
    """Create a TokenValidator wired to CommonSettings (or any subclass).

    Reads ``ACCESS_TOKEN_ALGORITHM``, ``ACCESS_SECRET_KEY`` /
    ``ACCESS_PUBLIC_KEY``, ``TOKEN_ISSUER``, ``TOKEN_AUDIENCE``, and
    optionally ``JWKS_URI`` / ``JWKS_CACHE_TTL_SECONDS`` from *settings*.

    When ``JWKS_URI`` is set and the algorithm is asymmetric, a
    ``JwksKeyResolver`` is used instead of a static public key — enabling
    zero-downtime key rotation without redeploying consumer services.  A
    plain ``http://`` ``JWKS_URI`` is accepted only where
    ``internal_http_allowed`` says so (``local``/``development``, a
    single-label service name, ``localhost`` or loopback, or
    ``ALLOW_INTERNAL_HTTP=true``); otherwise the resolver raises ``ValueError``.

    The ``AUTH_SERVICE_ROLE`` field (``"issuer"`` or ``"consumer"``) is not
    read here; it drives startup enforcement in ``check_config_health()``.
    By the time this factory runs, settings have already been validated.

    Args:
        settings: A CommonSettings (or compatible) instance.
        hooks: Optional ValidationHooks for logging / metrics callbacks.

    Returns:
        A module-level–safe TokenValidator ready for request-time use.
    """
    algo = settings.ACCESS_TOKEN_ALGORITHM
    config = _validation_config(settings, algo)

    jwks_uri: Optional[str] = getattr(settings, "JWKS_URI", None) or None
    if jwks_uri and algo in ASYMMETRIC_ALGORITHMS:
        resolver = _jwks_resolver(settings, jwks_uri, algo)
        return TokenValidator(
            secrets=None, config=config, key_resolver=resolver, hooks=hooks
        )

    secret = _static_secret(settings, algo)
    return TokenValidator(secrets=secret, config=config, hooks=hooks)
