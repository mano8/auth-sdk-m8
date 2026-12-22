"""SV-D2 — one validation class per field.

Covers:
- each class's check: accepted values, refused vectors, messages without
  values, blank-as-unset for optional fields;
- the SV-Q5 plain-http host rule;
- the classification lookup;
- the SDK classes: every own field has exactly one class (SV-S2), every
  secret-class field is a SecretStr and the compatibility lists equal the
  classification (SV-S3, SV-F2);
- CommonSettings: the measured §1 probes are refused, plain http to a dotted
  host needs ALLOW_INTERNAL_HTTP, and secret values are distinct.
"""

import typing
from typing import Annotated, Any, List, Optional

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr, ValidationError
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.core.consumer import ConsumerAuthMixin
from auth_sdk_m8.core.setting_classes import (
    SECRET_CLASSES,
    SettingClass,
    enum,
    fields_of_class,
    flag,
    host,
    identifier,
    is_plain_http_host,
    number,
    path,
    secret_material,
    secret_password,
    secret_transport,
    setting_class_of,
    setting_classes_of,
    structured_list,
    structured_text,
    text,
    url,
    url_needs_internal_http,
)
from auth_sdk_m8.observability.settings import ObservabilitySettingsMixin
from tests.conftest import VALID_SETTINGS_KWARGS, IsolatedSettings

_STRONG = "Abcdef-1234_XYZ-abcdef-ghijkl-mnopqr-stuvwx"
_TAIL = "Qz7-VALUE-TAIL"


def _model(marker: SettingClass, base: Any = str) -> type[BaseModel]:
    class _M(BaseModel):
        # As CommonSettings: pydantic must not echo the input either.
        model_config = ConfigDict(hide_input_in_errors=True)
        F: Annotated[Optional[base], marker] = None  # type: ignore[valid-type]

    return _M


def _accepts(marker: SettingClass, value: Any, base: Any = str) -> Any:
    return _model(marker, base)(F=value).F


def _refuses(marker: SettingClass, value: Any, base: Any = str) -> str:
    with pytest.raises(ValidationError) as exc_info:
        _model(marker, base)(F=value)
    return str(exc_info.value)


# ── SettingClass ──────────────────────────────────────────────────────────────


def test_unknown_class_name_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown setting class"):
        SettingClass("secret.whatever")


def test_markers_compare_by_identity() -> None:
    """Two markers of one class carry different checks; they must not be equal."""
    assert number(1, 2) != number(1, 2)


def test_optional_reads_blank_as_unset() -> None:
    assert _accepts(text(10, optional=True), "   ") is None
    assert _accepts(secret_transport(optional=True), SecretStr(""), SecretStr) is None
    assert _accepts(secret_transport(optional=True), "", SecretStr) is None


def test_none_passes_every_check() -> None:
    assert _accepts(url(), None) is None


# ── secret classes ────────────────────────────────────────────────────────────


def test_transport_accepts_the_documented_rule() -> None:
    value = _accepts(secret_transport(), _STRONG, SecretStr)
    assert isinstance(value, SecretStr)
    assert _accepts(secret_transport(), "a" * 30 + "B1.", SecretStr) is not None
    assert _accepts(secret_transport(), "aB1~" + "x" * 4092, SecretStr) is not None


@pytest.mark.parametrize(
    "value",
    [
        "aB1-" + "x" * 27,  # 31 characters
        "aB1-" + "x" * 4093,  # 4097 characters
        "Abcdef$1234_XYZ-abcdef-ghijkl-mnopqr-stuv",  # $ outside the set
        "Abcdef#1234_XYZ-abcdef-ghijkl-mnopqr-stuv",  # #
        "Abcdef'1234_XYZ-abcdef-ghijkl-mnopqr-stuv",  # quote
        "Abcdef 1234_XYZ-abcdef-ghijkl-mnopqr-stuv",  # space
        "Abcdef\x001234_XYZ-abcdef-ghijkl-mnopqr-stu",  # NUL
        "abcdef-1234_xyz-abcdef-ghijkl-mnopqr-stuvwx",  # no upper
        "ABCDEF-1234_XYZ-ABCDEF-GHIJKL-MNOPQR-STUVWX",  # no lower
        "Abcdef-abcd_XYZ-abcdef-ghijkl-mnopqr-stuvwx",  # no digit
        "Abcdef1234XYZabcdefghijklmnopqrstuvwxyzAB",  # no symbol
    ],
)
def test_transport_refuses(value: str) -> None:
    message = _refuses(secret_transport(), value, SecretStr)
    # Control characters are refused on the raw input, before the class rule.
    assert "must be a valid secret key" in message or "control characters" in message
    assert value not in message


def test_password_accepts_a_strong_password() -> None:
    assert _accepts(secret_password(), "MyPassw0rd!", SecretStr) is not None


@pytest.mark.parametrize(
    "value",
    [
        "weak",
        "MyPassw0rd$",
        "MyPassw0rd#",
        'MyPassw0rd"',
        "MyPassw0rd'",
        "MyPassw0rd`",
        "MyPassw0rd\\",
        "My Passw0rd!",
        "MyPassw0rd!\x01",
        "MyPassw0rd!" + "x" * 1014,
    ],
)
def test_password_refuses(value: str) -> None:
    message = _refuses(secret_password(), value, SecretStr)
    assert "must be a strong password" in message or "control characters" in message


def test_secret_material_declared_format() -> None:
    marker = secret_material(r"sha256\$[0-9a-f]{32}\$[0-9a-f]{64}", "a hashed secret")
    good = "sha256$" + "a" * 32 + "$" + "b" * 64
    assert _accepts(marker, good, SecretStr) is not None
    assert "must be a hashed secret" in _refuses(marker, "sha256$zz$zz", SecretStr)
    assert "control" in _refuses(marker, good + "\n", SecretStr)
    long_marker = secret_material(r"a+", "a's", max_length=4)
    assert "must be a's" in _refuses(long_marker, "aaaaa", SecretStr)


# ── identifier / host / path / text ───────────────────────────────────────────


def test_identifier() -> None:
    marker = identifier(r"[a-z][a-z0-9-]{1,62}", "client id", max_length=63)
    assert _accepts(marker, "media-service") == "media-service"
    for bad in ("bad id; x", "Media", "a", "$(id)"):
        message = _refuses(marker, bad)
        assert "must be a valid client id identifier" in message
    assert "1 to 63 characters" in _refuses(marker, "a" * 10_000)
    assert "control" in _refuses(marker, "media\nservice")


@pytest.mark.parametrize(
    "value", ["localhost", "m8_db", "auth.example.com", "10.0.0.1:5432"]
)
def test_host_accepts(value: str) -> None:
    assert _accepts(host(), value) == value


@pytest.mark.parametrize("value", ["bad host", "a;b", "http://x", "a" * 254, "x\x00"])
def test_host_refuses(value: str) -> None:
    _refuses(host(), value)


@pytest.mark.parametrize("value", ["/opt/keys/private.pem", "/run/secrets/x"])
def test_path_accepts(value: str) -> None:
    assert _accepts(path(), value) == value


@pytest.mark.parametrize(
    "value",
    ["keys/private.pem", "/opt/../etc/passwd", "/opt/./keys", "/opt//keys", "/opt/k\n"],
)
def test_path_refuses(value: str) -> None:
    _refuses(path(), value)


def test_text_is_printable_and_bounded() -> None:
    assert _accepts(text(20, "header"), "default-src 'none'") is not None
    assert "control" in _refuses(text(100, "header"), "default-src 'none'\r\nX-Evil: 1")
    assert "0 to 5 characters" in _refuses(text(5), "toolong")


# ── url and the plain-http host rule ──────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [
        "https://auth.example.com/.well-known/jwks.json",
        "http://auth_user_service:8000/user/.well-known/jwks.json",
        "http://127.0.0.1:9000/x?y=1",
    ],
)
def test_url_accepts(value: str) -> None:
    assert _accepts(url(), value) == value


@pytest.mark.parametrize(
    "value,reason",
    [
        ("file:///etc/passwd", "http(s) URL"),
        ("javascript:alert(1)", "http(s) URL"),
        ("data:text/html,x", "http(s) URL"),
        ("ftp://host/x", "http(s) URL"),
        ("https://", "http(s) URL"),
        ("https://user:pass@auth.example.com/", "userinfo"),
        ("https://auth.example.com/#frag", "fragment"),
        ("https://auth.example.com/\r\nx", "control"),
    ],
)
def test_url_refuses(value: str, reason: str) -> None:
    assert reason in _refuses(url(), value)


@pytest.mark.parametrize(
    "host_name,plain",
    [
        ("auth_user_service", True),
        ("localhost", True),
        ("app.localhost", True),
        ("127.0.0.1", True),
        ("::1", True),
        ("auth.example.com", False),
        ("10.0.0.1", False),
        ("192.168.1.10", False),
        # IDNA maps these full stops to ".": a dotted host in disguise.
        ("vault\u3002example\u3002com", False),
        ("vault\uff0eexample\uff0ecom", False),
        ("vault\uff61example\uff61com", False),
        ("app\u3002localhost", False),
        ("v\u00e4ult", False),
    ],
)
def test_is_plain_http_host(host_name: str, plain: bool) -> None:
    assert is_plain_http_host(host_name) is plain


@pytest.mark.parametrize(
    "value,needs",
    [
        ("http://auth_user_service:8000/x", False),
        ("http://127.0.0.1:9000/x", False),
        ("http://[::1]:8000/x", False),
        ("http://localhost", False),
        ("http://auth.example.com/x", True),
        ("http://auth.example.com:8080?x=1", True),
        ("https://auth.example.com/x", False),
        ("http://vault\u3002example\u3002com:8200/", True),
        ("https://vault\u3002example\u3002com:8200/", False),
    ],
)
def test_url_needs_internal_http(value: str, needs: bool) -> None:
    assert url_needs_internal_http(value) is needs


# ── number / structured ───────────────────────────────────────────────────────


def test_number_bounds() -> None:
    assert _accepts(number(0, 10), 0, int) == 0
    assert "between 0 and 10" in _refuses(number(0, 10), 11, int)
    assert "between 0 and 10" in _refuses(number(0, 10), -1, int)


def test_structured_list() -> None:
    marker = structured_list(str.isalpha, "letters", max_items=2)

    class _L(BaseModel):
        F: Annotated[List[str], marker]

    assert _L(F=["ab"]).F == ["ab"]
    for bad, reason in (
        (["a1"], "letters"),
        (["a", "b", "c"], "at most 2"),
        (["a\n"], "control"),
    ):
        with pytest.raises(ValidationError, match=reason):
            _L(F=bad)


def test_structured_text() -> None:
    marker = structured_text(str.isalpha, "letters")
    assert _accepts(marker, "ab, cd") == "ab, cd"
    assert "letters" in _refuses(marker, "ab,c1")
    assert "1 to 4096" in _refuses(marker, "")


# ── lookup ────────────────────────────────────────────────────────────────────


class _Lookup(BaseModel):
    NONE: str = ""
    ONE: Annotated[int, number(1, 2)] = 1
    NESTED: Optional[Annotated[str, host()]] = None
    TWO: Annotated[Annotated[str, host()], text(5)] = "h"


def test_lookup() -> None:
    fields = _Lookup.model_fields
    assert setting_classes_of(fields["NONE"]) == []
    assert setting_class_of(fields["NONE"]) is None
    assert setting_class_of(fields["ONE"]) == "number"
    assert setting_class_of(fields["NESTED"]) == "host"
    assert len(setting_classes_of(fields["TWO"])) == 2
    assert setting_class_of(fields["TWO"]) is None
    assert fields_of_class(_Lookup, "number", "host") == ["ONE", "NESTED"]


# ── the SDK classes (SV-S2, SV-S3, SV-F2) ─────────────────────────────────────


def _own_fields(cls: type[BaseModel]) -> dict[str, Any]:
    # A field no base class declares. Not read from ``__annotations__``, which
    # Python 3.14 evaluates lazily and no longer keeps in the class __dict__.
    inherited = {
        name for base in cls.__mro__[1:] for name in getattr(base, "model_fields", {})
    }
    return {n: i for n, i in cls.model_fields.items() if n not in inherited}


@pytest.mark.parametrize(
    "cls", [CommonSettings, ConsumerAuthMixin, ObservabilitySettingsMixin]
)
def test_every_own_field_has_exactly_one_class(cls: type[BaseModel]) -> None:
    fields = _own_fields(cls)
    assert fields, cls
    unclassified = [
        name for name, info in fields.items() if len(setting_classes_of(info)) != 1
    ]
    assert unclassified == []


def test_common_settings_field_count() -> None:
    """The inventory's 80 CommonSettings fields, plus the 2 + 2 mixin fields."""
    assert len(_own_fields(CommonSettings)) == 80
    assert len(_own_fields(ConsumerAuthMixin)) == 2
    assert len(_own_fields(ObservabilitySettingsMixin)) == 2


def _is_secret_str(annotation: Any) -> bool:
    args = [a for a in typing.get_args(annotation) if a is not type(None)]
    return annotation is SecretStr or args == [SecretStr]


@pytest.mark.parametrize("cls", [CommonSettings, ConsumerAuthMixin])
def test_secret_class_fields_are_secret_str(cls: type[BaseModel]) -> None:
    for name in fields_of_class(cls, *SECRET_CLASSES):
        assert _is_secret_str(cls.model_fields[name].annotation), name


def test_compatibility_lists_equal_the_classification() -> None:
    assert sorted(CommonSettings.secret_fields) == sorted(
        fields_of_class(CommonSettings, *SECRET_CLASSES)
    )
    assert sorted(CommonSettings.passwords) == sorted(
        fields_of_class(CommonSettings, "secret.password")
    )
    assert sorted(CommonSettings.secret_keys) == sorted(
        fields_of_class(CommonSettings, "secret.transport")
    )


def test_secret_values_are_redacted_from_dumps() -> None:
    s = IsolatedSettings(**VALID_SETTINGS_KWARGS)
    dumped = repr(s) + str(s.model_dump())
    for name in fields_of_class(IsolatedSettings, *SECRET_CLASSES):
        value = getattr(s, name)
        if value is not None:
            assert value.get_secret_value() not in dumped, name


# ── CommonSettings: the §1 probes and the model rules ─────────────────────────


def _settings(**overrides: Any) -> IsolatedSettings:
    return IsolatedSettings(**{**VALID_SETTINGS_KWARGS, **overrides})


@pytest.mark.parametrize(
    "field,value",
    [
        ("ACCESS_TOKEN_ALGORITHM", "none"),
        ("ACCESS_TOKEN_ALGORITHM", "HS512"),
        ("JWKS_URI", "file:///etc/passwd"),
        ("CONTENT_SECURITY_POLICY", "default-src 'none'\r\nSet-Cookie: x=1"),
        ("REDIS_PORT", 99999),
        ("ACCESS_TOKEN_EXPIRE_MINUTES", -5),
        ("TOKEN_ISSUER", "$(id)"),
        ("TOKEN_AUDIENCE", "a b"),
        ("ACCESS_KEY_ID", "kid;rm"),
        ("DB_ENGINE", "MyISAM"),
        ("DB_CHARSET", "latin1"),
        ("ALLOWED_HOSTS", "good.example.com,bad host"),
        ("OAUTH_ALLOWED_REDIRECT_SCHEMES", "javascript:"),
        ("OAUTH_ALLOWED_REDIRECT_PREFIXES", "chrome-extension://abc #x"),
        ("SMTP_PORT", 0),
        ("EMAILS_FROM_NAME", "x" * 129),
        ("SENTRY_DSN", "https://sentry.example.com/1"),
        ("ACCESS_PUBLIC_KEY_FILE", "keys/public.pem"),
    ],
)
def test_measured_probes_are_refused(field: str, value: Any) -> None:
    with pytest.raises(ValidationError) as exc_info:
        _settings(**{field: value})
    assert field in str(exc_info.value)


class _Consumer(ConsumerAuthMixin, IsolatedSettings):
    pass


@pytest.mark.parametrize(
    "value", ["a", "changethis-is-not-the-only-check", "supersecret"]
)
def test_consumer_private_api_secret_is_transport(value: str) -> None:
    with pytest.raises(ValidationError, match="PRIVATE_API_SECRET"):
        _Consumer(**{**VALID_SETTINGS_KWARGS, "PRIVATE_API_SECRET": value})


class _WithMetrics(ObservabilitySettingsMixin, IsolatedSettings):
    pass


def test_metrics_groups_are_a_closed_set() -> None:
    assert _WithMetrics(**{**VALID_SETTINGS_KWARGS, "METRICS_GROUPS": "Traffic, auth"})
    with pytest.raises(ValidationError, match="METRICS_GROUPS"):
        _WithMetrics(**{**VALID_SETTINGS_KWARGS, "METRICS_GROUPS": "traffic,bogus"})


def test_sentry_dsn_is_redacted_secret_material() -> None:
    dsn = "https://abc123@o1.ingest.sentry.io/42"
    s = _settings(SENTRY_DSN=dsn)
    assert isinstance(s.SENTRY_DSN, SecretStr)
    assert dsn not in repr(s)


def test_blank_optional_values_read_as_unset() -> None:
    s = _settings(
        REDIS_SSL_CA="", CONTENT_SECURITY_POLICY="", REFRESH_SECRET_KEY_OLD=""
    )
    assert s.REDIS_SSL_CA is None
    assert s.CONTENT_SECURITY_POLICY is None
    assert s.REFRESH_SECRET_KEY_OLD is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("JWKS_URI", "http://auth.example.com/.well-known/jwks.json"),
        ("FRONTEND_HOST", "http://app.example.com"),
        ("BACKEND_HOST", "http://10.0.0.5:8000"),
        # A Unicode full stop is a dot to an IDNA client.
        ("JWKS_URI", "http://auth\u3002example\u3002com/.well-known/jwks.json"),
    ],
)
def test_plain_http_to_a_dotted_host_needs_the_opt_in(field: str, value: str) -> None:
    with pytest.raises(
        ValidationError, match=f"{field} use plain http:// to a dotted host"
    ):
        _settings(**{field: value})
    assert _settings(**{field: value, "ALLOW_INTERNAL_HTTP": True})


def test_plain_http_to_a_service_name_or_loopback_is_accepted() -> None:
    s = _settings(
        JWKS_URI="http://auth_user_service:8000/user/.well-known/jwks.json",
        BACKEND_HOST="http://127.0.0.1:9000",
        FRONTEND_HOST="http://localhost:5173",
    )
    assert s.JWKS_URI is not None


def test_consumer_introspection_url_follows_the_host_rule() -> None:
    with pytest.raises(ValidationError, match="INTROSPECTION_URL"):
        _Consumer(
            **{
                **VALID_SETTINGS_KWARGS,
                "INTROSPECTION_URL": "http://auth.example.com/x",
            }
        )


def test_reused_secret_values_are_refused_by_name() -> None:
    with pytest.raises(ValidationError) as exc_info:
        _settings(REFRESH_SECRET_KEY_OLD=VALID_SETTINGS_KWARGS["REFRESH_SECRET_KEY"])
    message = str(exc_info.value)
    assert "reused by REFRESH_SECRET_KEY and REFRESH_SECRET_KEY_OLD" in message
    assert VALID_SETTINGS_KWARGS["REFRESH_SECRET_KEY"] not in message


def test_reuse_across_classes_is_refused() -> None:
    with pytest.raises(ValidationError, match="DB_PASSWORD and REDIS_PASSWORD"):
        _settings(REDIS_PASSWORD=VALID_SETTINGS_KWARGS["DB_PASSWORD"])


class _SubclassSecret(IsolatedSettings):
    SERVICE_TOKEN: Annotated[Optional[SecretStr], secret_transport(optional=True)] = (
        None
    )


def test_subclass_secrets_join_the_distinctness_check() -> None:
    with pytest.raises(ValidationError, match="ACCESS_SECRET_KEY and SERVICE_TOKEN"):
        _SubclassSecret(
            **{
                **VALID_SETTINGS_KWARGS,
                "SERVICE_TOKEN": VALID_SETTINGS_KWARGS["ACCESS_SECRET_KEY"],
            }
        )


def test_flag_and_enum_markers() -> None:
    assert flag().name == "bool"
    assert enum().name == "enum"


class _EnvOnly(CommonSettings):
    model_config = SettingsConfigDict(env_file=None)


def test_error_never_echoes_a_refused_value(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in VALID_SETTINGS_KWARGS.items():
        monkeypatch.setenv(key, str(value))
    monkeypatch.setenv("TOKEN_ISSUER", f"$(id){_TAIL}")
    with pytest.raises(ValidationError) as exc_info:
        _EnvOnly()  # type: ignore[call-arg]
    assert _TAIL not in str(exc_info.value)


def test_allowed_hosts_accept_wildcards() -> None:
    s = _settings(ALLOWED_HOSTS="*,*.example.com,api.example.com,auth_user_service")
    assert s.ALLOWED_HOSTS == [
        "*",
        "*.example.com",
        "api.example.com",
        "auth_user_service",
    ]


class _LegacyListed(IsolatedSettings):
    """A subclass whose own secrets are listed but not yet classified."""

    CUSTOM_PASSWORD: Optional[SecretStr] = None
    CUSTOM_KEY: Optional[SecretStr] = None
    secret_fields: typing.ClassVar[List[str]] = [
        *CommonSettings.secret_fields,
        "CUSTOM_PASSWORD",
        "CUSTOM_KEY",
    ]
    passwords: typing.ClassVar[List[str]] = [
        *CommonSettings.passwords,
        "CUSTOM_PASSWORD",
    ]
    secret_keys: typing.ClassVar[List[str]] = [
        *CommonSettings.secret_keys,
        "CUSTOM_KEY",
    ]


def test_listed_unclassified_secrets_keep_their_strength_checks() -> None:
    """validate_sensitive_fields still covers a subclass's unclassified secrets."""
    with pytest.raises(
        ValidationError, match="CUSTOM_PASSWORD must be a strong password"
    ):
        _LegacyListed(**{**VALID_SETTINGS_KWARGS, "CUSTOM_PASSWORD": "weak"})
    with pytest.raises(ValidationError, match="CUSTOM_KEY must be a valid secret key"):
        _LegacyListed(**{**VALID_SETTINGS_KWARGS, "CUSTOM_KEY": "short"})


class _Log:
    def __init__(self) -> None:
        self.warnings: list[str] = []

    def warning(self, msg: str, *args: object) -> None:
        self.warnings.append(msg)

    def critical(self, msg: str, *args: object) -> None:  # pragma: no cover - unused
        raise AssertionError(msg)


def test_allow_internal_http_warns_at_every_start() -> None:
    from auth_sdk_m8.core.config_health import check_config_health

    on, off = _Log(), _Log()
    check_config_health(_settings(ALLOW_INTERNAL_HTTP=True), on)
    check_config_health(_settings(), off)
    assert sum("ALLOW_INTERNAL_HTTP=true" in w for w in on.warnings) == 1
    assert not any("ALLOW_INTERNAL_HTTP=true" in w for w in off.warnings)
