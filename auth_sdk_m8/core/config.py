"""CommonSettings — base pydantic-settings class for m8 microservices.

Requires the `config` extra:  pip install "auth-sdk-m8[config]"

Usage::

    from pathlib import Path
    from auth_sdk_m8.core.config import CommonSettings
    from auth_sdk_m8.utils.paths import find_dotenv
    from pydantic_settings import SettingsConfigDict

    class Settings(CommonSettings):
        ENV_FILE_DIR = Path(__file__).resolve().parent
        model_config = SettingsConfigDict(
            env_file=find_dotenv(ENV_FILE_DIR),
            env_file_encoding="utf-8",
        )
        MY_API_KEY: str

    settings = Settings()
"""

import re
from collections.abc import Mapping
from functools import lru_cache
from os import environ, getenv
from pathlib import Path
from typing import (
    Annotated,
    Any,
    ClassVar,
    Dict,
    Final,
    FrozenSet,
    List,
    Literal,
    Optional,
    Tuple,
)
from urllib.parse import quote_plus

from pydantic import (
    AliasChoices,
    ConfigDict,
    EmailStr,
    HttpUrl,
    PrivateAttr,
    SecretStr,
    TypeAdapter,
    ValidationError,
    computed_field,
    field_validator,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from auth_sdk_m8.core.config_health import check_config_health as check_config_health
from auth_sdk_m8.core.env_keys import EnvKeyPolicy, unknown_env_keys_message
from auth_sdk_m8.core.placeholders import assert_no_placeholders
from auth_sdk_m8.core.setting_classes import (
    SECRET_CLASSES,
    enum,
    fields_of_class,
    flag,
    host,
    identifier,
    number,
    path,
    secret_material,
    secret_password,
    secret_transport,
    structured_list,
    structured_text,
    text,
    url,
    url_needs_internal_http,
)
from auth_sdk_m8.schemas.shared import ValidationConstants

# ── Vault keys read outside the model (SV-Q4, Appendix C item 5) ─────────────

#: Undeclared keys ``settings_customise_sources`` reads itself. The unknown-key
#: check allows them, refuses a typo of one, and classifies their values.
VAULT_ENV_KEYS: Final[Tuple[str, ...]] = (
    "SECRET_PROVIDER",
    "VAULT_ADDR",
    "VAULT_TOKEN",
)
#: Keys sentry_sdk (3.x) reads from the process environment itself. They share
#: the ``SENTRY_DSN`` namespace but are not settings of this class, so the
#: unknown-key check allows them by exact name; a typo of one is refused.
SENTRY_SDK_ENV_KEYS: Final[Tuple[str, ...]] = (
    "SENTRY_AGENT_HINTS",
    "SENTRY_BAGGAGE",
    "SENTRY_DEBUG",
    "SENTRY_ENVIRONMENT",
    "SENTRY_KEEP_ALIVE",
    "SENTRY_PRINT_ENVELOPES",
    "SENTRY_RELEASE",
    "SENTRY_SPOTLIGHT",
    "SENTRY_TRACE",
    "SENTRY_USE_ENVIRONMENT",
)
#: Start of the refusal of a malformed Vault key.
VAULT_SETTING_ERROR: Final[str] = "Invalid Vault setting"

_SECRET_PROVIDERS: Final[Tuple[str, ...]] = ("env", "vault")
# The strings pydantic reads as a true bool.
_TRUE_VALUES: Final[FrozenSet[str]] = frozenset({"1", "on", "t", "true", "y", "yes"})
_HIDE_INPUT: Final[ConfigDict] = ConfigDict(hide_input_in_errors=True)
_VAULT_ADAPTERS: Final[Dict[str, "TypeAdapter[Any]"]] = {
    # enum (env, vault) is checked in _vault_value_error.
    "VAULT_ADDR": TypeAdapter(Annotated[str, url()], config=_HIDE_INPUT),
    "VAULT_TOKEN": TypeAdapter(
        Annotated[SecretStr, secret_transport()], config=_HIDE_INPUT
    ),
}


def _vault_value_error(key: str, value: str) -> Optional[str]:
    """Return why the Vault key *key* refuses *value*, naming the rule only."""
    if key == "SECRET_PROVIDER":
        if value.lower() in _SECRET_PROVIDERS:
            return None
        return "SECRET_PROVIDER must be env or vault"
    try:
        _VAULT_ADAPTERS[key].validate_python(value)
    except ValidationError as exc:
        message = str(exc.errors(include_input=False)[0]["msg"])
        return f"{key} {message.removeprefix('Value error, ')}"
    return None


def _check_vault_env(env: Mapping[str, str]) -> None:
    """Refuse a malformed ``SECRET_PROVIDER``, ``VAULT_ADDR`` or ``VAULT_TOKEN``.

    An empty value counts as unset. Plain ``http`` to a dotted Vault host needs
    ``ALLOW_INTERNAL_HTTP=true`` in the process environment itself: Vault is
    read before the settings files are parsed.

    Raises:
        ValueError: A value contains the placeholder or breaks its class. The
            message names the key and the rule, never the value.
    """
    present = {key: value for key in VAULT_ENV_KEYS if (value := env.get(key, ""))}
    assert_no_placeholders(present)
    errors = [
        error
        for key, value in present.items()
        if (error := _vault_value_error(key, value)) is not None
    ]
    opted_in = env.get("ALLOW_INTERNAL_HTTP", "").lower() in _TRUE_VALUES
    if url_needs_internal_http(present.get("VAULT_ADDR", "")) and not opted_in:
        errors.append(
            "VAULT_ADDR uses plain http:// to a dotted host: use https://, a "
            "single-label service name or localhost, or set "
            "ALLOW_INTERNAL_HTTP=true in the process environment"
        )
    if errors:
        raise ValueError(f"{VAULT_SETTING_ERROR}: {'; '.join(errors)}.")


# ── Secret providers ──────────────────────────────────────────────────────────


class SecretProvider:
    """Abstract base for retrieving secrets from various backends."""

    def get(self, key: str) -> Optional[str]:
        """Return the secret value for *key*, or None if not found."""
        raise NotImplementedError


class EnvProvider(SecretProvider):
    """Fetch secrets from OS environment variables."""

    def get(self, key: str) -> Optional[str]:
        """Return the value of the environment variable *key*, or None."""
        return getenv(key)


class VaultProvider(SecretProvider):
    """Fetch secrets from HashiCorp Vault (production/staging only)."""

    def __init__(self, addr: str, token: str) -> None:
        try:
            import hvac  # type: ignore[import-untyped]  # noqa: PLC0415
        except ImportError as e:
            raise RuntimeError("hvac library is required for Vault integration") from e
        self._client = hvac.Client(url=addr, token=token)

    def get(self, key: str) -> Optional[str]:
        """Retrieve a secret at ``secret/data/app`` with the given key."""
        result = self._client.secrets.kv.v2.read_secret_version(path="app")
        return result.get("data", {}).get("data", {}).get(key)


def _build_vault_source(vault_addr: str, vault_token: str) -> Any:
    """Return a pydantic-settings callable source that reads secrets from Vault."""
    provider = VaultProvider(vault_addr, vault_token)

    def _vault_source(_settings: Any = None) -> Dict[str, Any]:
        return {
            key: val
            for key in REQUIRE_UPDATE_FIELDS
            if (val := provider.get(key)) is not None
        }

    return _vault_source


def _vault_source_from_env() -> Any:
    """Return the Vault source in production or staging with ``SECRET_PROVIDER=vault``.

    The address and token are checked before Vault is contacted, so a
    malformed token is never sent and plain ``http`` never reaches a dotted
    host without the opt-in.
    """
    env = getenv("ENVIRONMENT", "").lower()
    secret_provider = getenv("SECRET_PROVIDER", "").lower()
    if env not in {"production", "staging"} or secret_provider != "vault":  # nosec B105 - a provider name
        return None
    vault_addr = getenv("VAULT_ADDR")
    vault_token = getenv("VAULT_TOKEN")
    token_file = "/run/secrets/vault_token"  # nosec B105
    if not vault_token and Path(token_file).is_file():
        vault_token = Path(token_file).read_text(encoding="utf-8").strip()
    _check_vault_env({**environ, "VAULT_TOKEN": vault_token or ""})
    if vault_addr and vault_token:
        return _build_vault_source(vault_addr, vault_token)
    return None


def _read_secret_file(path_str: str, env_name: str) -> str:
    """Return the stripped contents of a `*_FILE` secret mount.

    Args:
        path_str: Filesystem path taken from the ``<ENV NAME>_FILE`` env var.
        env_name: The env name of the owning field, used only for error
            messages.

    Raises:
        ValueError: The path does not point at a readable file (fail-closed —
            a missing secret file is a deployment misconfiguration, never a
            silent fallback to a plaintext value).
    """
    path = Path(path_str)
    if not path.is_file():
        raise ValueError(
            f"{env_name}_FILE points to a missing file: {path}. "
            "Mount the secret file or unset the *_FILE variable."
        )
    return path.read_text(encoding="utf-8").strip()


def _field_env_names(settings_cls: type[BaseSettings]) -> List[Tuple[str, str, str]]:
    """Return ``(field, env name, init key)`` for each name a field is read from.

    The env name is ``env_prefix`` + the field name, or each string alias of
    the field (``validation_alias``, ``alias`` or the choices of an
    ``AliasChoices``). The init key is what the model accepts for that value:
    the field name, or the alias itself.
    """
    prefix = settings_cls.model_config.get("env_prefix") or ""
    names: List[Tuple[str, str, str]] = []
    for name, info in settings_cls.model_fields.items():
        alias = info.validation_alias or info.alias
        if isinstance(alias, AliasChoices):
            names.extend(
                (name, choice, choice)
                for choice in alias.choices
                if isinstance(choice, str)
            )
        elif isinstance(alias, str):
            names.append((name, alias, alias))
        else:
            names.append((name, prefix + name, name))
    return names


def _dotenv_name(env_name: str, case_sensitive: bool) -> str:
    """Return *env_name* as a dotenv source stores it (lower case unless sensitive)."""
    return env_name if case_sensitive else env_name.lower()


def _take_dotenv_file_keys(
    settings_cls: type[BaseSettings], dotenv_source: Any
) -> Dict[str, str]:
    """Move the ``<NAME>_FILE`` keys of a dotenv source to the ``_FILE`` source.

    A dotenv source returns a key that names no field as an extra input, which
    ``extra="forbid"`` refuses: ``DB_PASSWORD_FILE`` in a ``.env`` file stopped
    startup, although the same key passes in the process environment and a
    compose stack that mounts its env file as ``.env`` holds it in both. The
    ``_FILE`` forms of the declared names are taken out of the dotenv source
    here and returned as ``{env name: path}``. A key that is itself a declared
    name stays a field value, and a misspelt ``_FILE`` key names no field, so
    the dotenv source still refuses it.
    """
    env_vars = getattr(dotenv_source, "env_vars", None)
    if not isinstance(env_vars, Mapping):
        return {}
    case_sensitive = bool(settings_cls.model_config.get("case_sensitive"))
    names = [env_name for _, env_name, _ in _field_env_names(settings_cls)]
    declared = {_dotenv_name(name, case_sensitive) for name in names}
    remaining = dict(env_vars)
    taken: Dict[str, str] = {}
    for name in names:
        key = _dotenv_name(f"{name}_FILE", case_sensitive)
        if key in declared or key not in remaining:
            continue
        path_str = remaining.pop(key)
        if path_str:
            taken[name] = path_str
    dotenv_source.env_vars = remaining
    return taken


def _decode_file_value(
    source: Any,
    settings_cls: type[BaseSettings],
    field_name: str,
    env_name: str,
    raw: str,
) -> Any:
    """Read a ``_FILE`` value as the same text in ``<FIELD>`` would be read.

    *source* is the settings source the ``_FILE`` key came from. A structured
    setting (a mapping, a list, a model) holds JSON, decoded by that source's
    own rules, so ``NoDecode`` and union fields behave as in the environment.
    The error names the key, never the file's contents.
    """
    if not isinstance(source, PydanticBaseSettingsSource):
        return raw
    field = settings_cls.model_fields[field_name]
    try:
        return source.prepare_field_value(field_name, field, raw, False)
    except ValueError:
        raise ValueError(
            f"{env_name}_FILE does not hold valid JSON for the structured "
            f"setting {field_name}."
        ) from None


def _build_file_secret_source(
    settings_cls: type[BaseSettings],
    env_source: Any = None,
    dotenv_source: Any = None,
) -> Any:
    """Return a settings source implementing the Docker/K8s `*_FILE` convention.

    For any model field ``FOO``, if ``FOO_FILE`` points at a readable file, the
    file's contents become the value of ``FOO``, read like the same text in
    ``FOO`` itself: stripped, and decoded from JSON for a structured setting.
    This lets the production overlay mount secrets under ``/run/secrets/*``
    (Docker secrets / SOPS / Vault agent / K8s) instead of inlining plaintext
    values into env files. Field names are resolved once from the concrete
    settings subclass, so every secret declared by a service is covered
    without an explicit allowlist. File contents are never logged. The
    ``_FILE`` key follows the name the field is read from, so a class with
    ``env_prefix`` or aliases reads ``<PREFIX><FIELD>_FILE`` or
    ``<ALIAS>_FILE``: the names the unknown-key check allows.

    The key is read from *dotenv_source*'s file first, then from the process
    environment, the order of plain values (``settings_customise_sources``).
    *env_source* and *dotenv_source* are the class's env and dotenv sources;
    without them the key comes from the process environment only and the
    contents stay text.
    """
    file_keys = tuple(_field_env_names(settings_cls))
    from_dotenv = _take_dotenv_file_keys(settings_cls, dotenv_source)

    def _file_secret_source(_settings: Any = None) -> Dict[str, Any]:
        values: Dict[str, Any] = {}
        for field_name, env_name, init_key in file_keys:
            source, path_str = dotenv_source, from_dotenv.get(env_name)
            if not path_str:
                source, path_str = env_source, getenv(f"{env_name}_FILE")
            if path_str:
                raw = _read_secret_file(path_str, env_name)
                values[init_key] = _decode_file_value(
                    source, settings_cls, field_name, env_name, raw
                )
        return values

    return _file_secret_source


def parse_cors(value: str) -> List[str]:
    """Parse a comma-separated CORS origins string into a validated list.

    Each origin is validated against ``HTTP_HOST_REGEX``.

    Raises:
        ValueError: If any origin is invalid or the string is empty.
    """
    host_pattern = ValidationConstants.HTTP_HOST_REGEX
    origins: List[str] = []
    for index, origin in enumerate(value.split(",")):
        origin = origin.strip().rstrip("/")
        if not origin:
            continue
        if not host_pattern.match(origin):
            # The entry's position, never its value (SV-S6).
            raise ValueError(
                f"Invalid origin in BACKEND_CORS_ORIGINS at entry {index}: "
                "expected an http(s) origin with a host and an optional port."
            )
        origins.append(origin)
    if not origins:
        raise ValueError("BACKEND_CORS_ORIGINS must contain at least one valid origin")
    return origins


# ── Field-class helpers (settings-validation SV-D2) ──────────────────────────

_FailureMode = Annotated[Literal["fail_open", "fail_closed"], enum()]
# A token claim (iss / aud): an http(s) URL or a plain name, no spaces, quotes,
# shell or other metacharacters.
_TOKEN_CLAIM_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._:/-]*"  # nosec B105 - a regex, not a secret
_EMAIL_PATTERN = r"[^\s@]+@[^\s@]+"
_SENTRY_DSN_PATTERN = (
    r"https?://[A-Za-z0-9]+@[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9/._-]+"
)
_URI_SCHEME = re.compile(r"[a-z][a-z0-9+.-]{0,31}://")
_URI_SCHEME_RULE = "a URI scheme followed by :// (for example chrome-extension://)"
_REDIRECT_PREFIX = re.compile(r"[a-z][a-z0-9+.-]{0,31}://[^\s#]{1,512}")
_REDIRECT_PREFIX_RULE = "a scheme:// prefix with no whitespace or #"
_ALLOWED_HOST_RULE = "a host name, '*' or '*.' followed by a host name"


def _token_claim() -> Any:
    return identifier(
        _TOKEN_CLAIM_PATTERN, "token claim", max_length=255, optional=True
    )


def _email(optional: bool = False) -> Any:
    return identifier(_EMAIL_PATTERN, "email", max_length=254, optional=optional)


def _is_uri_scheme(item: str) -> bool:
    return bool(_URI_SCHEME.fullmatch(item))


def _is_redirect_prefix(item: str) -> bool:
    return bool(_REDIRECT_PREFIX.fullmatch(item))


def _is_allowed_host(item: str) -> bool:
    if item == "*":
        return True
    name = item[2:] if item.startswith("*.") else item
    return bool(ValidationConstants.HOST_REGEX.match(name))


def _is_cors_origin(item: str) -> bool:
    origin = item.rstrip("/")
    return not origin or bool(ValidationConstants.HTTP_HOST_REGEX.match(origin))


REQUIRE_UPDATE_FIELDS: List[str] = [
    "ACCESS_SECRET_KEY",
    "DB_PASSWORD",
    "REDIS_PASSWORD",
]


def _assert_key_strength(pem: str, algo: str, *, is_private: bool) -> None:
    """Raise ValueError if an asymmetric key fails minimum strength requirements.

    Args:
        pem: PEM-encoded key material (private or public).
        algo: JWT algorithm the key will be used with (``RS256``, ``ES256``).
        is_private: ``True`` when *pem* encodes a private key.

    Raises:
        ValueError: Key cannot be parsed, wrong type, or is too weak.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: PLC0415
    from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
        load_pem_private_key,
        load_pem_public_key,
    )

    encoded = pem.encode()
    try:
        key: Any = (
            load_pem_private_key(encoded, password=None)
            if is_private
            else load_pem_public_key(encoded)
        )
    except Exception as exc:
        raise ValueError(f"Cannot parse PEM key material: {exc}") from exc

    if algo == "RS256":
        if not isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
            raise ValueError(f"RS256 requires an RSA key; got {type(key).__name__}")
        if key.key_size < 2048:
            raise ValueError(
                f"RS256 requires a minimum 2048-bit RSA key; "
                f"loaded key is {key.key_size} bits"
            )
    elif algo == "ES256":
        if not isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
            raise ValueError(f"ES256 requires an EC key; got {type(key).__name__}")
        from cryptography.hazmat.primitives.asymmetric.ec import (  # noqa: PLC0415
            SECP256R1,
        )

        if not isinstance(key.curve, SECP256R1):
            raise ValueError(
                f"ES256 requires a P-256 (secp256r1) EC curve; "
                f"loaded key uses {type(key.curve).__name__}"
            )


class CommonSettings(BaseSettings):
    """Base settings class for all m8 microservices.

    Subclass this in each service and add service-specific fields.
    """

    # Validation errors name the field and the rule but never repeat the
    # input. Pydantic's default ``input_value=`` prints the rejected value, and
    # for a model-level check the whole input dict, which holds every secret
    # read from kwargs, env, .env, *_FILE or Vault. A subclass that declares its
    # own ``model_config`` keeps this: pydantic merges configs on inheritance.
    #
    # ``extra="forbid"`` refuses an undeclared key in a dotenv file, the init
    # arguments or Vault. The process environment, which pydantic-settings
    # never checks, is covered by _refuse_unknown_env_keys (SV-Q4).
    model_config = SettingsConfigDict(hide_input_in_errors=True, extra="forbid")

    ENV_FILE_DIR: ClassVar[Path] = Path(__file__).resolve().parent
    #: The class reads ``<FIELD>_FILE`` keys (the ``_FILE`` source of
    #: settings_customise_sources). A subclass that replaces the sources
    #: without it sets ``False``, so such a key is refused, not ignored.
    SECRET_FILE_SOURCE: ClassVar[bool] = True
    #: Prefixes of test or tooling keys the class's own tests set in a
    #: settings namespace (for example ``MEDIA_TEST_``). They are allowed; no
    #: field may start with one (the settings audit checks).
    RESERVED_ENV_PREFIXES: ClassVar[Tuple[str, ...]] = ()
    #: Exact keys a library or platform of the service reads from the process
    #: environment that fall in a settings namespace (for example a Kubernetes
    #: service link such as ``API_PORT``). They are allowed by exact name; a
    #: typo of one is refused. The Vault and sentry_sdk keys are always allowed.
    ALLOWED_ENV_KEYS: ClassVar[Tuple[str, ...]] = ()

    @classmethod
    def declared_env_keys(cls) -> FrozenSet[str]:
        """Return the environment names the class reads its fields from."""
        return frozenset(env_name for _, env_name, _ in _field_env_names(cls))

    required_fields: ClassVar[List[str]] = [
        "DOMAIN",
        "ENVIRONMENT",
        "API_PREFIX",
        "PROJECT_NAME",
        "STACK_NAME",
        "FRONTEND_HOST",
    ]
    # Kept for compatibility (the issuer's debug dump redacts secret_fields).
    # They must equal the classification (SV-F2): secret_fields every
    # secret-class field, passwords the secret.password ones and secret_keys
    # the secret.transport ones. A subclass that adds a secret extends them.
    secret_fields: ClassVar[List[str]] = [
        "SECRET_KEY",
        "ACCESS_SECRET_KEY",
        "REFRESH_SECRET_KEY",
        "REFRESH_SECRET_KEY_OLD",
        "EVENT_SIGNING_KEY",
        "SENTRY_DSN",
        "DB_PASSWORD",
        "REDIS_PASSWORD",
    ]
    passwords: ClassVar[List[str]] = ["DB_PASSWORD", "REDIS_PASSWORD"]
    secret_keys: ClassVar[List[str]] = [
        "SECRET_KEY",
        "ACCESS_SECRET_KEY",
        "REFRESH_SECRET_KEY",
        "REFRESH_SECRET_KEY_OLD",
        "EVENT_SIGNING_KEY",
    ]
    # Published dev/test keys from this repo's own examples and test suite.
    # Any of these appearing in a production config is a copy-paste mistake.
    _dev_placeholder_keys: ClassVar[frozenset[str]] = frozenset(
        {
            # conftest.py VALID_KEY / WRONG_KEY (public in git, pass SECRET_KEY_REGEX)
            "Abcdef-1234_XYZ-abcdef-ghijkl-mnopqr-stuvwx",
            "Zyxwvu-9876_ABC-zyxwvu-tsrqpo-nmlkji-hgfedc",
            # conftest.py DEV_REFRESH_KEY / DEV_EVENT_KEY (distinct per SV-S3)
            "Devref-2345_RFK-devref-abcdef-ghijkl-mnopqr",
            "Devevt-3456_EVK-devevt-abcdef-ghijkl-mnopqr",
        }
    )

    # ── Core ──────────────────────────────────────────────────────────────────
    DOMAIN: Annotated[str, host()]
    ENVIRONMENT: Annotated[
        Literal["local", "development", "staging", "production"], enum()
    ]
    API_PREFIX: Annotated[
        str, identifier(ValidationConstants.URL_PATH_STR_REGEX.pattern, "URL path")
    ]
    SET_OPEN_API: Annotated[bool, flag()] = True
    SET_DOCS: Annotated[bool, flag()] = True
    SET_REDOC: Annotated[bool, flag()] = True
    # Explicit opt-in to serve docs endpoints in production (ENVIRONMENT==
    # "production" or STRICT_PRODUCTION_MODE).  Default False (secure-by-default);
    # set True for public/open-source APIs that intentionally publish live docs.
    SERVE_DOCS_IN_PRODUCTION: Annotated[bool, flag()] = False
    PROJECT_NAME: Annotated[
        str, identifier(ValidationConstants.KEY_REGEX.pattern, "project name")
    ]
    STACK_NAME: Annotated[
        str, identifier(ValidationConstants.SLUG_REGEX.pattern, "stack name")
    ]

    # ── CORS / Frontend ───────────────────────────────────────────────────────
    BACKEND_HOST: Annotated[HttpUrl, url()]
    FRONTEND_HOST: Annotated[HttpUrl, url()]
    BACKEND_CORS_ORIGINS: Annotated[
        str, structured_text(_is_cors_origin, "an http(s) origin")
    ]

    # ── OAuth redirect policy ─────────────────────────────────────────────────
    # URI schemes accepted as redirect_target at /google-api/login-url/.
    # Default: chrome-extension:// only. Comma-separated for multiple clients.
    # Web schemes (http://, https://) must be explicitly listed and paired with
    # OAUTH_ALLOWED_REDIRECT_PREFIXES by the auth service before use.
    OAUTH_ALLOWED_REDIRECT_SCHEMES: Annotated[
        List[str], structured_list(_is_uri_scheme, _URI_SCHEME_RULE)
    ] = ["chrome-extension://"]

    @field_validator("OAUTH_ALLOWED_REDIRECT_SCHEMES", mode="before")
    @classmethod
    def parse_redirect_schemes(cls, v: object) -> List[str]:
        """Parse comma-separated redirect schemes from env."""
        if isinstance(v, str):
            return [s.strip() for s in v.split(",") if s.strip()]
        return list(v) if v else ["chrome-extension://"]  # type: ignore[call-overload]

    # Optional: restrict to known extension IDs (empty = open public-client model).
    # Set to chrome-extension://abc123.../ to pin specific extensions.
    # See README: redirect URI is a delivery channel, not an identity binding mechanism.
    OAUTH_ALLOWED_REDIRECT_PREFIXES: Annotated[
        List[str], structured_list(_is_redirect_prefix, _REDIRECT_PREFIX_RULE)
    ] = []

    @field_validator("OAUTH_ALLOWED_REDIRECT_PREFIXES", mode="before")
    @classmethod
    def parse_redirect_prefixes(cls, v: object) -> List[str]:
        """Parse comma-separated redirect prefix allowlist from env."""
        if isinstance(v, str):
            return [s.strip() for s in v.split(",") if s.strip()]
        return list(v) if v else []  # type: ignore[call-overload]

    # CORS scheme allowlist — required for extension fetch() calls.
    # Extension sends Origin: chrome-extension://{id}. Standard CORSMiddleware
    # only matches exact origins — this enables scheme-level matching via regex.
    # Only chrome-extension:// is supported; custom schemes require custom impl.
    CORS_ALLOWED_ORIGIN_SCHEMES: Annotated[
        List[str], structured_list(_is_uri_scheme, _URI_SCHEME_RULE)
    ] = []

    # ── Trusted hosts ─────────────────────────────────────────────────────────
    # Allowlist of Host header values accepted by Starlette's
    # TrustedHostMiddleware.  None (default) disables host checking — operators
    # must set this in production.  Comma-separated when sourced from env.
    # Examples: "example.com,www.example.com" (prod), "localhost" (local),
    # "testserver" (test client).
    ALLOWED_HOSTS: Annotated[
        Optional[List[str]], structured_list(_is_allowed_host, _ALLOWED_HOST_RULE)
    ] = None

    @field_validator("ALLOWED_HOSTS", mode="before")
    @classmethod
    def parse_allowed_hosts(cls, v: object) -> Optional[List[str]]:
        """Parse comma-separated allowed hosts from env."""
        if v is None:
            return None
        if isinstance(v, str):
            hosts = [h.strip() for h in v.split(",") if h.strip()]
            return hosts if hosts else None
        return list(v) if v else None  # type: ignore[call-overload]

    @field_validator("CORS_ALLOWED_ORIGIN_SCHEMES", mode="before")
    @classmethod
    def parse_cors_origin_schemes(cls, v: object) -> List[str]:
        """Parse comma-separated CORS origin scheme allowlist from env."""
        if isinstance(v, str):
            return [s.strip() for s in v.split(",") if s.strip()]
        return list(v) if v else []  # type: ignore[call-overload]

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    @classmethod
    def validate_cors_origins(cls, v: str) -> str:
        """Validate each origin in the comma-separated list."""
        if not isinstance(v, str):
            raise ValueError("BACKEND_CORS_ORIGINS must be a comma-separated string.")
        parse_cors(v)
        return v

    @computed_field  # type: ignore[prop-decorator]
    @property
    def ALLOWED_ORIGINS(self) -> List[str]:
        """Combine BACKEND_CORS_ORIGINS with FRONTEND_HOST."""
        frontend = str(self.FRONTEND_HOST).rstrip("/")
        origins = parse_cors(self.BACKEND_CORS_ORIGINS)
        if frontend not in origins:
            origins.append(frontend)
        return origins

    # ── Security / Tokens ─────────────────────────────────────────────────────
    # Deprecated: no longer used for token signing. Kept for backward compat.
    SECRET_KEY: Annotated[Optional[SecretStr], secret_transport(optional=True)] = None
    # HS256: set ACCESS_SECRET_KEY (symmetric).
    # RS256/ES256: provide key files via ACCESS_PRIVATE_KEY_FILE / ACCESS_PUBLIC_KEY_FILE
    # (Docker/K8s volume mount) or ACCESS_PUBLIC_KEY_FILE + JWKS_URI for consumers.
    ACCESS_SECRET_KEY: Annotated[
        Optional[SecretStr], secret_transport(optional=True)
    ] = None
    # File paths — the only supported way to supply RSA/EC key material.
    # Mount ./keys:/opt/keys:ro and set these to the container paths.
    ACCESS_PRIVATE_KEY_FILE: Annotated[Optional[str], path(optional=True)] = None
    ACCESS_PUBLIC_KEY_FILE: Annotated[Optional[str], path(optional=True)] = None
    # Internal — populated by _load_pem_files from the *_FILE paths above.
    # Not settable via environment variable.
    _access_private_key: Optional[SecretStr] = PrivateAttr(default=None)
    _access_public_key: Optional[str] = PrivateAttr(default=None)

    @property
    def ACCESS_PRIVATE_KEY(self) -> Optional[SecretStr]:
        """RSA/EC private key loaded from ACCESS_PRIVATE_KEY_FILE."""
        return self._access_private_key

    @property
    def ACCESS_PUBLIC_KEY(self) -> Optional[str]:
        """RSA/EC public key loaded from ACCESS_PUBLIC_KEY_FILE."""
        return self._access_public_key

    # Always HS256 (internal).
    REFRESH_SECRET_KEY: Annotated[SecretStr, secret_transport()]
    # Set during key rotation.
    REFRESH_SECRET_KEY_OLD: Annotated[
        Optional[SecretStr], secret_transport(optional=True)
    ] = None
    # SECURE-BY-DEFAULT (BREAKING in 1.0.0): the default access-token algorithm
    # is RS256 (asymmetric / JWKS).  HS256 (shared secret) is still fully
    # supported but must be opted into explicitly by setting
    # ACCESS_TOKEN_ALGORITHM=HS256 and providing ACCESS_SECRET_KEY.  Refresh
    # tokens are internal and remain HS256 always.
    # The closed set is what security/factory.py implements; never "none".
    ACCESS_TOKEN_ALGORITHM: Annotated[Literal["HS256", "RS256", "ES256"], enum()] = (
        "RS256"
    )
    # A closed set of one, enforced by _enforce_refresh_algorithm.
    REFRESH_TOKEN_ALGORITHM: Annotated[str, enum()] = "HS256"
    # Controls session persistence and JTI blacklisting strategy:
    #   stateless — pure JWT, no Redis or DB session required
    #   hybrid    — access tokens are stateless; refresh JTIs tracked in Redis
    #   stateful  — full Redis blacklist + DB session (default, current behaviour)
    TOKEN_MODE: Annotated[Literal["stateless", "stateful", "hybrid"], enum()] = (
        "stateful"
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_stateless(self) -> bool:
        """True when TOKEN_MODE is ``stateless`` — no Redis or DB session needed."""
        return self.TOKEN_MODE == "stateless"  # nosec B105 - token mode name, not a password

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_stateful(self) -> bool:
        """True when TOKEN_MODE is ``stateful`` — full Redis blacklist + DB session."""
        return self.TOKEN_MODE == "stateful"  # nosec B105 - token mode name, not a password

    @computed_field  # type: ignore[prop-decorator]
    @property
    def requires_redis(self) -> bool:
        """True when THIS service owns and manages a Redis instance.

        Only issuers in hybrid/stateful mode need local Redis:
          hybrid issuer  → refresh token allowlist
          stateful issuer → access token blacklist + refresh allowlist

        Consumer services never need local auth Redis in any mode:
          stateless/hybrid consumer → access tokens are stateless, no blacklist
          stateful consumer         → revocation delegated via HTTP introspection
        """
        return self.AUTH_SERVICE_ROLE == "issuer" and not self.is_stateless

    ACCESS_TOKEN_EXPIRE_MINUTES: Annotated[int, number(1, 1440)] = 30
    REFRESH_TOKEN_EXPIRE_MINUTES: Annotated[int, number(1, 525600)] = 120
    REFRESH_TOKEN_COOKIE_EXPIRE_SECONDS: Annotated[int, number(1, 31536000)] = 3600
    # When set, issued tokens embed this as the `iss` claim and validation
    # enforces a match.  Both services must agree on this value.
    TOKEN_ISSUER: Annotated[Optional[str], _token_claim()] = None
    # When set, issued tokens embed this as the `aud` claim.  Set to the
    # consuming service's URL so tokens issued for a different audience are
    # rejected.  Both services must agree on this value.
    TOKEN_AUDIENCE: Annotated[Optional[str], _token_claim()] = None
    # SECURE-BY-DEFAULT (BREAKING in 1.0.0): strict access-token validation is
    # ON by default.  The SDK's validation wiring (build_access_validator)
    # enforces both `iss` and `aud` binding, and startup REQUIRES TOKEN_ISSUER
    # and TOKEN_AUDIENCE to be set (fail-closed at boot).  Opt out only for
    # single-service / dev deployments that do not need cross-service token
    # boundaries by setting TOKEN_STRICT_VALIDATION=false — validation then
    # falls back to the permissive profile (iss/aud enforced only when set).
    TOKEN_STRICT_VALIDATION: Annotated[bool, flag()] = True
    # RS256/ES256 only — key ID embedded in the JWT `kid` header and served
    # in /.well-known/jwks.json.  If unset the auth service derives a stable
    # fingerprint from the public key.  Consumer services do not need to set
    # this; they receive it via the JWKS document.
    ACCESS_KEY_ID: Annotated[
        Optional[str], identifier(r"[A-Za-z0-9._-]+", "key id", optional=True)
    ] = None
    # Consumer services: full URL of the auth service JWKS endpoint.
    # When set, build_access_validator() uses JwksKeyResolver instead of a
    # static public key — enabling zero-downtime key rotation.
    # Example: "https://auth.example.com/user/.well-known/jwks.json"
    JWKS_URI: Annotated[Optional[str], url(optional=True)] = None
    JWKS_CACHE_TTL_SECONDS: Annotated[int, number(1, 86400)] = 300
    # Declares whether this process issues tokens (signs and serves JWKS) or
    # only validates tokens from another issuer.  Drives role-aware enforcement
    # in check_config_health(): consumers must not hold private keys; issuers
    # with asymmetric algorithms must hold a private key.
    AUTH_SERVICE_ROLE: Annotated[Literal["issuer", "consumer"], enum()] = "issuer"

    # When true, warnings that indicate production security risks become fatal
    # errors, aborting startup.  Recommended for staging/production CI gates.
    STRICT_PRODUCTION_MODE: Annotated[bool, flag()] = False
    # Break-glass flag: allow plain http:// on inter-service URL fields (JWKS_URI,
    # INTROSPECTION_URL) even in staging/production.  Intended only for trusted
    # single-host Docker deployments where all traffic stays on a private bridge
    # network.  Defaults False: http:// URLs warn in prod and are fatal under
    # STRICT unless this opt-in is set; setting it opts the runtime health check
    # out of the http:// warning.  Ignored in local/dev (http:// always allowed).
    ALLOW_INTERNAL_HTTP: Annotated[bool, flag()] = False
    # Controls the Secure flag on session cookies (Starlette SessionMiddleware
    # https_only parameter).  Defaults True; only set False in local/dev.
    SESSION_COOKIE_SECURE: Annotated[bool, flag()] = True

    # ── Response security headers (tiered) ─────────────────────────────────────
    # Wired by auth_sdk_m8.security.headers.add_security_headers_middleware
    # (shared by consumer services via fastapi_m8.create_app and by fa-auth's own
    # app). Three tiers:
    #   1. Always-on: X-Content-Type-Options, X-Frame-Options.
    #   2. Production-gated (ENVIRONMENT=="production" or STRICT_PRODUCTION_MODE):
    #      Referrer-Policy, Permissions-Policy.
    #   3. Express opt-in only (HSTS_ENABLED / CONTENT_SECURITY_POLICY_ENABLED):
    #      HSTS and CSP. These are browser-persisted and hard to reverse, so they
    #      are NEVER inferred from the production gate and NEVER emitted when
    #      ENVIRONMENT=="local" even if opted in.
    # Set SECURITY_HEADERS_ENABLED=false to suppress the whole layer.
    SECURITY_HEADERS_ENABLED: Annotated[bool, flag()] = True
    # HSTS — express opt-in. Browser-persisted: enabling it on a host reached over
    # plain HTTP (or on localhost) poisons the HTTPS cache for HSTS_MAX_AGE
    # seconds. Only enable behind a TLS-terminating proxy. Never emitted locally.
    HSTS_ENABLED: Annotated[bool, flag()] = False
    # HSTS max-age in seconds (0 also disables the header). Only applies when
    # HSTS_ENABLED is True.
    HSTS_MAX_AGE: Annotated[int, number(0, 63072000)] = 31536000  # 1 year
    HSTS_INCLUDE_SUBDOMAINS: Annotated[bool, flag()] = True
    # CSP — express opt-in. Can silently break pages/tooling, so off by default.
    CONTENT_SECURITY_POLICY_ENABLED: Annotated[bool, flag()] = False
    # Content-Security-Policy value used when CONTENT_SECURITY_POLICY_ENABLED is
    # True. None → a tight default suitable for a JSON API (`default-src 'none';
    # frame-ancestors 'none'; base-uri 'none'; form-action 'none'`). Override for
    # services that serve HTML.
    CONTENT_SECURITY_POLICY: Annotated[
        Optional[str], text(4096, "header", optional=True)
    ] = None
    REFERRER_POLICY: Annotated[str, text(256, "header")] = (
        "strict-origin-when-cross-origin"
    )
    PERMISSIONS_POLICY: Annotated[str, text(4096, "header")] = (
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
        "magnetometer=(), microphone=(), payment=(), usb=()"
    )

    # ── Event-stream signing ──────────────────────────────────────────────────
    # SECURE-BY-DEFAULT (BREAKING in 1.0.0): event-stream payloads are HMAC-SHA256
    # signed and consumers reject unsigned/forged events.  The fa-auth SSE bridge
    # (AuthEventStreamClient) verifies each frame with EVENT_SIGNING_KEY.
    #   EVENT_SIGNING_ENABLED          — master switch (default True).  When
    #     True, EVENT_SIGNING_KEY is required at startup (fail-closed at boot).
    #     Set False to disable signing entirely (opt-out).
    #   EVENT_SIGNING_KEY              — shared HMAC secret; all publishers and
    #     subscribers on a channel must share it.  Must satisfy SECRET_KEY_REGEX.
    #   EVENT_SIGNING_ACCEPT_UNSIGNED  — transitional rollout flag.  When True,
    #     consumers accept BOTH signed and unsigned messages (still rejecting
    #     forged signatures) so a mixed fleet can migrate.  Default False
    #     (signed-required); flip back to False once every publisher signs.
    EVENT_SIGNING_ENABLED: Annotated[bool, flag()] = True
    EVENT_SIGNING_KEY: Annotated[
        Optional[SecretStr], secret_transport(optional=True)
    ] = None
    EVENT_SIGNING_ACCEPT_UNSIGNED: Annotated[bool, flag()] = False

    # A Sentry DSN carries its key as userinfo, so it is secret material, not
    # a url-class field.
    SENTRY_DSN: Annotated[
        Optional[SecretStr],
        secret_material(
            _SENTRY_DSN_PATTERN,
            "a Sentry DSN, http(s)://key@host/project",
            optional=True,
        ),
    ] = None
    # "Mariadb" and "Mysql" share the mysql+pymysql driver family but are
    # distinct declared/verified server dialects — never conflate them
    # (supported database contract, workspace plan Â§4.6).
    SELECTED_DB: Annotated[Literal["Mysql", "Mariadb", "Postgres"], enum()] = "Mysql"

    # ── Database ─────────────────────────────────────────────────────────────
    DB_ENGINE: Annotated[Literal["InnoDB"], enum()] = "InnoDB"
    DB_CHARSET: Annotated[Literal["utf8mb4"], enum()] = "utf8mb4"
    DB_HOST: Annotated[str, host()]
    DB_PORT: Annotated[int, number(1, 65535)]
    DB_DATABASE: Annotated[
        str,
        identifier(
            ValidationConstants.KEY_REGEX.pattern, "database name", max_length=64
        ),
    ]
    DB_USER: Annotated[
        str,
        identifier(
            ValidationConstants.KEY_REGEX.pattern, "database user", max_length=63
        ),
    ]
    DB_PASSWORD: Annotated[SecretStr, secret_password()]

    @staticmethod
    def _validate_password(field_name: str, secret: SecretStr) -> SecretStr:
        raw = secret.get_secret_value()
        if not ValidationConstants.PASSWORD_REGEX.match(raw):
            raise ValueError(
                f"{field_name} must be at least 8 characters and include "
                "upper, lower, digit, and special character."
            )
        return secret

    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        """Build the SQLAlchemy connection URI for the selected database.

        The URI carries ``DB_PASSWORD``, so it is a plain property, not a
        ``computed_field``: it stays out of the ``repr``, the ``str`` and every
        dump, where ``DB_PASSWORD`` itself shows redacted.
        """
        validated_password = self._validate_password("DB_PASSWORD", self.DB_PASSWORD)
        encoded_password = quote_plus(validated_password.get_secret_value())
        credentials = (
            f"{self.DB_USER}:{encoded_password}@"
            f"{self.DB_HOST}:{self.DB_PORT}/{self.DB_DATABASE}"
        )
        if self.SELECTED_DB == "Postgres":
            return f"postgresql+psycopg2://{credentials}"
        return f"mysql+pymysql://{credentials}"

    # ── Redis ─────────────────────────────────────────────────────────────────
    # Optional for consumer services — only issuers in hybrid/stateful mode
    # need local Redis.  Validated by _enforce_redis_for_issuers.
    REDIS_HOST: Annotated[Optional[str], host(optional=True)] = None
    REDIS_PORT: Annotated[Optional[int], number(1, 65535)] = None
    REDIS_USER: Annotated[
        Optional[str],
        identifier(
            ValidationConstants.KEY_REGEX.pattern,
            "Redis user",
            max_length=64,
            optional=True,
        ),
    ] = None
    REDIS_PASSWORD: Annotated[Optional[SecretStr], secret_password(optional=True)] = (
        None
    )
    REDIS_SSL: Annotated[bool, flag()] = False
    REDIS_SSL_CA: Annotated[Optional[str], path(optional=True)] = None
    REDIS_SSL_CERT: Annotated[Optional[str], path(optional=True)] = None
    REDIS_SSL_KEY: Annotated[Optional[str], path(optional=True)] = None

    # ── Rate limiting ─────────────────────────────────────────────────────────
    LOGIN_RATE_LIMIT_REQUESTS: Annotated[int, number(1, 1000)] = 5
    LOGIN_RATE_LIMIT_WINDOW_MINUTES: Annotated[int, number(1, 1440)] = 15
    REFRESH_RATE_LIMIT_REQUESTS: Annotated[int, number(1, 1000)] = 10
    REFRESH_RATE_LIMIT_WINDOW_MINUTES: Annotated[int, number(1, 1440)] = 5

    # ── Auth degradation policy ───────────────────────────────────────────────
    # Controls service behaviour when Redis is unavailable for each security
    # control.  fail_open: allow through.  fail_closed: return 503.
    # AUTH_STRICT_MODE=true overrides all per-control modes to fail_closed.
    # When AUTH_STRICT_MODE is not set, it follows the production gate
    # (ENVIRONMENT == "production" or STRICT_PRODUCTION_MODE): see
    # _derive_auth_strict_mode.  Set it explicitly to opt out (3.5.0).
    AUTH_STRICT_MODE: Annotated[bool, flag()] = False
    REFRESH_VALIDATION_FAILURE_MODE: _FailureMode = "fail_closed"
    SESSION_WRITE_FAILURE_MODE: _FailureMode = "fail_closed"
    RATE_LIMIT_FAILURE_MODE: _FailureMode = "fail_open"
    ACCESS_REVOCATION_FAILURE_MODE: _FailureMode = "fail_closed"

    def effective_failure_mode(
        self,
        control: Literal[
            "refresh_validation", "session_write", "rate_limit", "access_revocation"
        ],
    ) -> Literal["fail_open", "fail_closed"]:
        """Return the effective failure mode for *control*, respecting AUTH_STRICT_MODE."""
        if self.AUTH_STRICT_MODE:
            return "fail_closed"
        return {
            "refresh_validation": self.REFRESH_VALIDATION_FAILURE_MODE,
            "session_write": self.SESSION_WRITE_FAILURE_MODE,
            "rate_limit": self.RATE_LIMIT_FAILURE_MODE,
            "access_revocation": self.ACCESS_REVOCATION_FAILURE_MODE,
        }[control]

    # ── Email (optional) ──────────────────────────────────────────────────────
    SMTP_HOST: Annotated[Optional[str], host(optional=True)] = None
    SMTP_PORT: Annotated[int, number(1, 65535)] = 587
    EMAILS_FROM_EMAIL: Annotated[Optional[EmailStr], _email(optional=True)] = None
    EMAILS_FROM_NAME: Annotated[Optional[str], text(128, optional=True)] = None
    EMAIL_TEST_USER: Annotated[EmailStr, _email()] = "test@example.com"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def emails_enabled(self) -> bool:
        """True when SMTP_HOST and EMAILS_FROM_EMAIL are both configured."""
        return bool(self.SMTP_HOST and self.EMAILS_FROM_EMAIL)

    # ── Docs/OpenAPI gating ───────────────────────────────────────────────────
    # Docs endpoints are gated off in production (ENVIRONMENT=="production" or
    # STRICT_PRODUCTION_MODE=True) regardless of the raw SET_* flags, UNLESS
    # SERVE_DOCS_IN_PRODUCTION=True explicitly opts back in.  Non-production:
    # effective value == configured value (dev DX preserved).

    @property
    def _docs_gated(self) -> bool:
        """True when production hides docs and the operator has not opted in."""
        is_production = self.ENVIRONMENT == "production" or self.STRICT_PRODUCTION_MODE
        return is_production and not self.SERVE_DOCS_IN_PRODUCTION

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_set_open_api(self) -> bool:
        """OpenAPI schema enabled unless gated off by production mode."""
        return self.SET_OPEN_API and not self._docs_gated

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_set_docs(self) -> bool:
        """Swagger UI enabled unless gated off by production mode."""
        return self.SET_DOCS and not self._docs_gated

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_set_redoc(self) -> bool:
        """ReDoc UI enabled unless gated off by production mode."""
        return self.SET_REDOC and not self._docs_gated

    # ── Validators ────────────────────────────────────────────────────────────

    # The placeholder rule (SV-D1) runs twice. The before pass sees the raw
    # input from every source (kwargs, .env, the environment, *_FILE, the
    # secrets directory, Vault), so the refusal is clear even where parsing
    # would fail first. The after pass sees the final model, so it also
    # catches a code default, in this class or a subclass.

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_env_keys(cls, data: Any) -> Any:
        """Refuse a mistyped or unsupported process-environment key (SV-Q4).

        An undeclared key in a setting's namespace (its first ``_`` token), or
        within two edits of a setting, stops startup instead of being ignored.
        The Vault keys are allowed and their values classified.
        """
        found = _env_key_policy(cls).find(environ)
        if found:
            raise ValueError(unknown_env_keys_message(found))
        _check_vault_env(environ)
        return data

    @model_validator(mode="before")
    @classmethod
    def _refuse_placeholder_input(cls, data: Any) -> Any:
        """Refuse a raw input value that contains the placeholder."""
        if isinstance(data, Mapping):
            assert_no_placeholders(data)
        return data

    @model_validator(mode="after")
    def _refuse_placeholder_values(self) -> "CommonSettings":
        """Refuse a final field value, code defaults included, with the placeholder."""
        assert_no_placeholders(
            {name: getattr(self, name) for name in type(self).model_fields}
        )
        return self

    @model_validator(mode="after")
    def _derive_auth_strict_mode(self) -> "CommonSettings":
        """Default AUTH_STRICT_MODE to the production gate when it is not set.

        An explicit value, from the environment or a keyword argument, always
        wins.  The field stays out of ``model_fields_set``, so an unset value
        remains distinguishable.  This runs before every subclass validator,
        so they read the effective value.
        """
        if "AUTH_STRICT_MODE" not in self.model_fields_set:
            self.__dict__["AUTH_STRICT_MODE"] = (
                self.ENVIRONMENT == "production" or self.STRICT_PRODUCTION_MODE
            )
        return self

    @model_validator(mode="after")
    def _enforce_plain_http_hosts(self) -> "CommonSettings":
        """Refuse plain http:// to a dotted host on any url-class field (SV-Q5).

        Plain http is accepted for a single-label service name, localhost,
        *.localhost or a loopback address. Any other host needs https, or the
        explicit ALLOW_INTERNAL_HTTP escape hatch, in every environment.
        """
        if self.ALLOW_INTERNAL_HTTP:
            return self
        offending = [
            name
            for name in fields_of_class(type(self), "url")
            if (value := getattr(self, name, None)) is not None
            and url_needs_internal_http(value)
        ]
        if offending:
            raise ValueError(
                f"{', '.join(offending)} use plain http:// to a dotted host. Use "
                "https://, a single-label service name or localhost, or set "
                "ALLOW_INTERNAL_HTTP=true for a trusted internal network."
            )
        return self

    @model_validator(mode="after")
    def _enforce_distinct_secrets(self) -> "CommonSettings":
        """Every secret-class value of a service is distinct (SV-S3, SV-D4)."""
        seen: Dict[str, str] = {}
        reused: List[str] = []
        for name in fields_of_class(type(self), *SECRET_CLASSES):
            value = getattr(self, name, None)
            if value is None:
                continue
            raw = value.get_secret_value()
            if raw in seen:
                reused.append(f"{seen[raw]} and {name}")
            else:
                seen[raw] = name
        if reused:
            raise ValueError(
                f"Secret values must be distinct; reused by {'; '.join(reused)}. "
                "Generate a separate value for each."
            )
        return self

    @model_validator(mode="after")
    def _enforce_refresh_algorithm(self) -> "CommonSettings":
        """Refresh tokens are internal and must always use symmetric HS256 signing."""
        if self.REFRESH_TOKEN_ALGORITHM != "HS256":  # nosec B105
            raise ValueError(
                "REFRESH_TOKEN_ALGORITHM must be HS256. "
                "Refresh tokens are internal and must use symmetric signing."
            )
        return self

    @model_validator(mode="after")
    def _load_pem_files(self) -> "CommonSettings":
        """Load PEM content from *_FILE paths into private attributes."""
        if self.ACCESS_PRIVATE_KEY_FILE:
            path = Path(self.ACCESS_PRIVATE_KEY_FILE)
            if not path.is_file():
                raise ValueError(f"ACCESS_PRIVATE_KEY_FILE not found: {path}")
            self._access_private_key = SecretStr(path.read_text().strip())
        if self.ACCESS_PUBLIC_KEY_FILE:
            path = Path(self.ACCESS_PUBLIC_KEY_FILE)
            if not path.is_file():
                raise ValueError(f"ACCESS_PUBLIC_KEY_FILE not found: {path}")
            self._access_public_key = path.read_text().strip()
        return self

    @model_validator(mode="after")
    def _validate_redis_ssl(self) -> "CommonSettings":
        """Enforce Redis TLS configuration consistency."""
        if self.REDIS_SSL and not self.REDIS_SSL_CA:
            raise ValueError("REDIS_SSL_CA is required when REDIS_SSL=true")
        for value, name in [
            (self.REDIS_SSL_CA, "REDIS_SSL_CA"),
            (self.REDIS_SSL_CERT, "REDIS_SSL_CERT"),
            (self.REDIS_SSL_KEY, "REDIS_SSL_KEY"),
        ]:
            if value and not Path(value).is_file():
                raise ValueError(f"{name} file not found: {value}")
        if bool(self.REDIS_SSL_CERT) ^ bool(self.REDIS_SSL_KEY):
            raise ValueError(
                "REDIS_SSL_CERT and REDIS_SSL_KEY must both be set or both unset"
            )
        return self

    @model_validator(mode="after")
    def _enforce_redis_for_issuers(self) -> "CommonSettings":
        """Issuers in hybrid/stateful mode must supply all four REDIS_* fields."""
        if self.AUTH_SERVICE_ROLE == "issuer" and not self.is_stateless:
            missing: list[str] = []
            for name in ("REDIS_HOST", "REDIS_PORT", "REDIS_USER"):
                if not getattr(self, name):  # None or ""
                    missing.append(name)
            # SecretStr is always truthy — must unwrap to check for empty value
            if (
                self.REDIS_PASSWORD is None
                or not self.REDIS_PASSWORD.get_secret_value()
            ):
                missing.append("REDIS_PASSWORD")
            if missing:
                raise ValueError(
                    f"AUTH_SERVICE_ROLE=issuer with TOKEN_MODE={self.TOKEN_MODE} "
                    f"requires all REDIS_* fields; missing or empty: {missing}"
                )
        return self

    @model_validator(mode="after")
    def _enforce_strict_token_binding(self) -> "CommonSettings":
        """Require TOKEN_ISSUER/TOKEN_AUDIENCE when strict validation is on.

        Secure-by-default: with ``TOKEN_STRICT_VALIDATION`` enabled (the
        default) the SDK enforces ``iss``/``aud`` binding, which is meaningless
        without both values configured.  Fail closed at boot with a clear
        message instead of silently issuing/accepting unbound tokens.  Operators
        that genuinely do not need cross-service boundaries opt out via
        ``TOKEN_STRICT_VALIDATION=false``.
        """
        if not self.TOKEN_STRICT_VALIDATION:
            return self
        missing: list[str] = []
        if not (self.TOKEN_ISSUER and self.TOKEN_ISSUER.strip()):
            missing.append("TOKEN_ISSUER")
        if not (self.TOKEN_AUDIENCE and self.TOKEN_AUDIENCE.strip()):
            missing.append("TOKEN_AUDIENCE")
        if missing:
            raise ValueError(
                f"TOKEN_STRICT_VALIDATION=true requires {missing} to be set so "
                "tokens are bound to a specific issuer and audience. "
                "Set both values, or set TOKEN_STRICT_VALIDATION=false for "
                "single-service/dev deployments that do not need cross-service "
                "token boundaries."
            )
        return self

    @model_validator(mode="after")
    def _enforce_event_signing_key(self) -> "CommonSettings":
        """Require a strong EVENT_SIGNING_KEY when event signing is enabled.

        Secure-by-default: event-bus payloads are signed unless
        ``EVENT_SIGNING_ENABLED=false``.  Mirrors ``_enforce_redis_for_issuers``
        — fail closed at boot if the master switch is on but no usable key is
        configured.
        """
        if not self.EVENT_SIGNING_ENABLED:
            return self
        # A blank key reads as unset, and its strength is the field's
        # secret.transport class.
        if self.EVENT_SIGNING_KEY is None:
            raise ValueError(
                "EVENT_SIGNING_ENABLED=true requires EVENT_SIGNING_KEY to be "
                "set so event-bus payloads can be HMAC-signed. Set a strong "
                "EVENT_SIGNING_KEY, or set EVENT_SIGNING_ENABLED=false to "
                "disable event signing."
            )
        return self

    @model_validator(mode="after")
    def _validate_key_material(self) -> "CommonSettings":
        """Ensure the right key material is present for the configured algorithm."""
        algo = self.ACCESS_TOKEN_ALGORITHM
        if algo == "HS256":
            if not self.ACCESS_SECRET_KEY:
                raise ValueError(
                    "ACCESS_SECRET_KEY is required when ACCESS_TOKEN_ALGORITHM=HS256"
                )
        else:
            # Consumers use JWKS_URI (preferred) or ACCESS_PUBLIC_KEY_FILE.
            # The auth service needs ACCESS_PRIVATE_KEY_FILE + ACCESS_PUBLIC_KEY_FILE.
            if not self.ACCESS_PUBLIC_KEY and not self.JWKS_URI:
                raise ValueError(
                    f"ACCESS_TOKEN_ALGORITHM={algo} requires a public key source. "
                    "Auth service: set ACCESS_PRIVATE_KEY_FILE and ACCESS_PUBLIC_KEY_FILE. "
                    "Consumer: set JWKS_URI (preferred) or ACCESS_PUBLIC_KEY_FILE."
                )
        return self

    @model_validator(mode="after")
    def _validate_key_strength(self) -> "CommonSettings":
        """Enforce minimum cryptographic strength for asymmetric key material."""
        algo = self.ACCESS_TOKEN_ALGORITHM
        if algo == "HS256":
            return self
        if self._access_private_key:
            _assert_key_strength(
                self._access_private_key.get_secret_value(), algo, is_private=True
            )
        elif self._access_public_key:
            _assert_key_strength(self._access_public_key, algo, is_private=False)
        # Consumer with only JWKS_URI — no local key to validate here.
        return self

    @model_validator(mode="after")
    def validate_sensitive_fields(self) -> "CommonSettings":
        """Enforce strength requirements on passwords and secret keys."""
        for name in self.secret_fields:
            secret = getattr(self, name, None)
            if not isinstance(secret, SecretStr):
                continue
            raw = secret.get_secret_value().strip()
            if name in self.passwords:
                if not ValidationConstants.PASSWORD_REGEX.match(raw):
                    raise ValueError(
                        f"{name} must be a strong password: "
                        "8+ chars, upper, lower, digit, special char."
                    )
            if name in self.secret_keys:
                if not ValidationConstants.SECRET_KEY_REGEX.match(raw):
                    raise ValueError(f"{name} must be a valid secret key.")
        return self

    @model_validator(mode="after")
    def enforce_secure_and_required_values(self) -> "CommonSettings":
        """Ensure required fields are present and not empty.

        The placeholder check that used to live here, an exact match on
        ``secret_fields`` only, is replaced by the placeholder rule above,
        which covers every field, nested value and source.
        """
        for field_item in self.required_fields:
            val = getattr(self, field_item, None)
            if not val or (isinstance(val, str) and not val.strip()):
                raise ValueError(f"'{field_item}' must be provided and not be empty.")
        return self

    @model_validator(mode="after")
    def _guard_production_placeholder_keys(self) -> "CommonSettings":
        """Reject published dev/test keys in production.

        Any key from ``_dev_placeholder_keys`` that passes strength checks is
        still forbidden in production — it indicates a copy-paste from the
        repo's own examples or test suite rather than a genuine secret.
        Gated on the same ``is_production`` idiom used by ``_docs_gated``.
        """
        is_production = self.ENVIRONMENT == "production" or self.STRICT_PRODUCTION_MODE
        if not is_production:
            return self
        fields_to_check = list(self.secret_keys) + ["EVENT_SIGNING_KEY"]
        for field_name in fields_to_check:
            val = getattr(self, field_name, None)
            if val is None:
                continue
            raw = val.get_secret_value() if hasattr(val, "get_secret_value") else val
            if isinstance(raw, str) and raw.strip() in self._dev_placeholder_keys:
                raise ValueError(
                    f"'{field_name}' contains a well-known development key. "
                    "Generate a unique secret for production."
                )
        return self

    @classmethod
    def settings_customise_sources(  # type: ignore[override]
        cls,
        _settings_cls: "type[CommonSettings]",
        init_settings: Any,
        env_settings: Any,
        dotenv_settings: Any,
        file_secret_settings: Any,
    ) -> "Tuple[Any, ...]":
        """Source priority: init kwargs > *_FILE secrets > .env > env > secrets-dir > Vault.

        The ``*_FILE`` source is placed directly below init kwargs so a mounted
        secret file overrides a plaintext value in ``.env`` or the process
        environment — the production overlay sources secrets from files, not from
        inlined env values — while explicit constructor kwargs (tests) still win.
        A ``<FIELD>_FILE`` key may sit in the ``.env`` file or the process
        environment (the ``.env`` one first, as for plain values), and the
        file is read like ``<FIELD>`` itself: a structured setting holds JSON.
        """
        sources: list[Any] = [
            init_settings,
            _build_file_secret_source(_settings_cls, env_settings, dotenv_settings),
            dotenv_settings,
            env_settings,
            file_secret_settings,
        ]
        vault_source = _vault_source_from_env()
        if vault_source is not None:
            sources.append(vault_source)
        return tuple(sources)


@lru_cache(maxsize=256)
def _env_key_policy(cls: "type[CommonSettings]") -> EnvKeyPolicy:
    """Return the unknown-key policy of *cls*, built once per class."""
    return EnvKeyPolicy(
        cls.declared_env_keys(),
        file_source=cls.SECRET_FILE_SOURCE,
        allowed=(*VAULT_ENV_KEYS, *SENTRY_SDK_ENV_KEYS, *cls.ALLOWED_ENV_KEYS),
        reserved_prefixes=cls.RESERVED_ENV_PREFIXES,
        case_sensitive=bool(cls.model_config.get("case_sensitive")),
    )
