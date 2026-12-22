"""CommonSettings refuses unknown process-environment keys (SV-Q4).

Covers:
- ``extra="forbid"`` on every source pydantic-settings checks (dotenv);
- the process-environment check: namespace and near refusals, ``_FILE``
  keys with and without the source, host keys, reserved prefixes, the
  accepted residual, ``env_prefix``, aliases and ``case_sensitive``;
- the Vault keys: allowed, classified, and checked before Vault is
  contacted;
- no refusal repeats a value.
"""

import sys
from pathlib import Path
from typing import Annotated, ClassVar, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest
from pydantic import AliasChoices, Field, ValidationError
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core.config import (
    SENTRY_SDK_ENV_KEYS,
    VAULT_ENV_KEYS,
    VAULT_SETTING_ERROR,
    CommonSettings,
    _env_key_policy,
)
from auth_sdk_m8.core.env_keys import UNKNOWN_ENV_KEY_ERROR
from auth_sdk_m8.core.setting_classes import text
from tests.conftest import VALID_SETTINGS_KWARGS, IsolatedSettings

_PROBE = "Probe-value-5d1c9a-never-echoed"
_TOKEN = "hvs.Unknownkey-1234_VTK-abcdef-ghijkl-mnopqr"


def _refusal(cls: type = IsolatedSettings) -> str:
    with pytest.raises((ValidationError, ValueError)) as exc_info:
        cls(**VALID_SETTINGS_KWARGS)
    message = str(exc_info.value)
    assert _PROBE not in message
    return message


# ── extra="forbid" ────────────────────────────────────────────────────────────


def test_extra_forbid_is_declared() -> None:
    assert CommonSettings.model_config["extra"] == "forbid"


def test_a_dotenv_typo_is_refused(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(f"REDIS_PASSWROD={_PROBE}\n", encoding="utf-8")

    class DotenvSettings(CommonSettings):
        model_config = SettingsConfigDict(env_file=dotenv)

    with pytest.raises(ValidationError) as exc_info:
        DotenvSettings(**VALID_SETTINGS_KWARGS)
    assert "redis_passwrod" in str(exc_info.value).lower()
    assert _PROBE not in str(exc_info.value)


# ── the process environment ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("key", "nearest"),
    [
        ("REDIS_PASSWROD", "REDIS_PASSWORD"),  # namespace
        ("ACESS_SECRET_KEY", "ACCESS_SECRET_KEY"),  # first token, one edit
        ("ENVIRONMNT", "ENVIRONMENT"),  # single-token field
        ("DOMIAN", "DOMAIN"),  # transposition
        ("SECRET_PROVDER", "SECRET_PROVIDER"),  # typo of a Vault key
        ("VAULT_ADR", "VAULT_ADDR"),
    ],
)
def test_a_mistyped_key_is_refused(
    monkeypatch: pytest.MonkeyPatch, key: str, nearest: str
) -> None:
    monkeypatch.setenv(key, _PROBE)
    message = _refusal()
    assert UNKNOWN_ENV_KEY_ERROR in message
    assert f"{key} (nearest setting: {nearest})" in message


def test_every_refused_key_is_listed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PASWORD", _PROBE)
    monkeypatch.setenv("REDIS_PASWORD", _PROBE)
    message = _refusal()
    assert "DB_PASWORD (nearest setting: DB_PASSWORD); REDIS_PASWORD" in message


def test_file_keys_need_the_file_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIS_PASSWORD_FILE", _PROBE)
    message = _refusal()
    assert "REDIS_PASSWORD_FILE (this settings class reads no _FILE keys" in message


def test_file_keys_are_read_with_the_file_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "redis_password"
    secret.write_text(VALID_SETTINGS_KWARGS["REDIS_PASSWORD"], encoding="utf-8")

    class FileSettings(CommonSettings):
        model_config = SettingsConfigDict(env_file=None)

    monkeypatch.setenv("REDIS_PASSWORD_FILE", str(secret))
    assert FileSettings.SECRET_FILE_SOURCE is True
    FileSettings(**VALID_SETTINGS_KWARGS)


@pytest.mark.parametrize(
    "key", ["SESSION_MANAGER", "EMAIL", "PATH", "FOO_BAR", "PYTHONDONTWRITEBYTECODE"]
)
def test_host_and_outside_keys_are_allowed(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    monkeypatch.setenv(key, "1")
    IsolatedSettings(**VALID_SETTINGS_KWARGS)


class _Reserved(IsolatedSettings):
    RESERVED_ENV_PREFIXES: ClassVar[Tuple[str, ...]] = ("DB_TEST_",)


def test_reserved_prefixes_are_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_TEST_ADMIN_URL", _PROBE)
    _Reserved(**VALID_SETTINGS_KWARGS)
    assert "DB_TEST_ADMIN_URL (nearest setting: DB_" in _refusal()


class _Prefixed(IsolatedSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")


def test_env_prefix_names_are_declared(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "APP_DB_PASSWORD" in _Prefixed.declared_env_keys()
    monkeypatch.setenv("APP_DB_PASWORD", _PROBE)
    assert "APP_DB_PASWORD (nearest setting: APP_DB_PASSWORD)" in _refusal(_Prefixed)


# Valid secret.password values, distinct from the kwargs' other secrets.
_PREFIXED_REDIS = "PrefixedRedisPassw0rd!"
_BARE_REDIS = "BareRedisPassw0rd!"
_NO_REDIS = {k: v for k, v in VALID_SETTINGS_KWARGS.items() if k != "REDIS_PASSWORD"}


class _FilePrefixed(CommonSettings):
    """A prefixed class that keeps the _FILE source."""

    model_config = SettingsConfigDict(env_file=None, env_prefix="APP_")


def test_env_prefix_file_key_is_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A prefixed class reads <PREFIX><FIELD>_FILE, the key the check allows."""
    secret = tmp_path / "redis_password"
    secret.write_text(_PREFIXED_REDIS, encoding="utf-8")
    monkeypatch.setenv("APP_REDIS_PASSWORD_FILE", str(secret))
    settings = _FilePrefixed(**_NO_REDIS)
    assert settings.REDIS_PASSWORD is not None
    assert settings.REDIS_PASSWORD.get_secret_value() == _PREFIXED_REDIS


def test_env_prefix_bare_file_key_is_not_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """<FIELD>_FILE without the prefix is not the field's key under env_prefix."""
    secret = tmp_path / "redis_password"
    secret.write_text(_BARE_REDIS, encoding="utf-8")
    monkeypatch.setenv("REDIS_PASSWORD_FILE", str(secret))
    # Not read, so the issuer's required REDIS_PASSWORD is missing.
    with pytest.raises(
        ValidationError, match=r"missing or empty: \['REDIS_PASSWORD'\]"
    ):
        _FilePrefixed(**_NO_REDIS)


def test_a_missing_prefixed_file_names_its_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("APP_REDIS_PASSWORD_FILE", str(tmp_path / "absent"))
    with pytest.raises(ValueError, match="APP_REDIS_PASSWORD_FILE points to"):
        _FilePrefixed(**_NO_REDIS)


_Text = Annotated[Optional[str], text(64, optional=True)]


class _Aliased(IsolatedSettings):
    ONE: _Text = Field(None, validation_alias="SVC_ONE")
    CHOICES: _Text = Field(None, validation_alias=AliasChoices("SVC_TWO", "SVC_THREE"))
    BOTH: _Text = Field(None, alias="SVC_FOUR")


def test_aliases_are_the_declared_names(monkeypatch: pytest.MonkeyPatch) -> None:
    names = _Aliased.declared_env_keys()
    assert {"SVC_ONE", "SVC_TWO", "SVC_THREE", "SVC_FOUR"} <= names
    assert not {"ONE", "CHOICES", "BOTH"} & names
    monkeypatch.setenv("SVC_THREE", "1")
    _Aliased(**VALID_SETTINGS_KWARGS)
    monkeypatch.setenv("SVC_ONEE", _PROBE)
    assert "SVC_ONEE (nearest setting: SVC_ONE)" in _refusal(_Aliased)


class _FileAliased(CommonSettings):
    """Aliased fields on a class that keeps the _FILE source."""

    model_config = SettingsConfigDict(env_file=None)
    ONE: _Text = Field(None, validation_alias="SVC_ONE")
    CHOICES: _Text = Field(None, validation_alias=AliasChoices("SVC_TWO", "SVC_THREE"))
    BOTH: _Text = Field(None, alias="SVC_FOUR")


def test_alias_file_keys_are_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An aliased field reads <ALIAS>_FILE, for each kind of alias."""
    for key in ("SVC_ONE", "SVC_THREE", "SVC_FOUR"):
        path = tmp_path / key.lower()
        path.write_text(f"from-{key.lower()}", encoding="utf-8")
        monkeypatch.setenv(f"{key}_FILE", str(path))
    settings = _FileAliased(**VALID_SETTINGS_KWARGS)
    assert (settings.ONE, settings.CHOICES, settings.BOTH) == (
        "from-svc_one",
        "from-svc_three",
        "from-svc_four",
    )


def test_case_sensitive_class_refuses_another_case(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CaseSensitive(IsolatedSettings):
        model_config = SettingsConfigDict(case_sensitive=True)

    monkeypatch.setenv("redis_password", _PROBE)
    IsolatedSettings(**VALID_SETTINGS_KWARGS)  # read case-insensitively
    message = _refusal(CaseSensitive)
    assert "redis_password (nearest setting: REDIS_PASSWORD)" in message


def test_the_policy_is_built_once_per_class() -> None:
    assert _env_key_policy(IsolatedSettings) is _env_key_policy(IsolatedSettings)


# ── third-party keys in a settings namespace ─────────────────────────────────


@pytest.mark.parametrize("key", SENTRY_SDK_ENV_KEYS)
def test_the_sentry_sdk_keys_are_allowed(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """sentry_sdk's own keys share SENTRY_DSN's namespace but are allowed."""
    monkeypatch.setenv(key, "1")
    IsolatedSettings(**VALID_SETTINGS_KWARGS)


def test_a_typo_of_a_sentry_sdk_key_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRY_ENVIROMENT", _PROBE)
    assert "SENTRY_ENVIROMENT (nearest setting: SENTRY_ENVIRONMENT)" in _refusal()


class _K8sLinked(IsolatedSettings):
    ALLOWED_ENV_KEYS: ClassVar[Tuple[str, ...]] = ("API_PORT", "API_SERVICE_HOST")


def test_a_class_allows_its_own_third_party_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ALLOWED_ENV_KEYS admits exact keys in a namespace, for its class only."""
    monkeypatch.setenv("API_PORT", "tcp://10.0.0.1:80")
    monkeypatch.setenv("API_SERVICE_HOST", "10.0.0.1")
    _K8sLinked(**VALID_SETTINGS_KWARGS)
    assert "API_PORT (nearest setting: API_PREFIX)" in _refusal()
    monkeypatch.setenv("API_SERVICE_HOTS", _PROBE)
    assert "API_SERVICE_HOTS (nearest setting: API_SERVICE_HOST)" in _refusal(
        _K8sLinked
    )


# ── the Vault keys ────────────────────────────────────────────────────────────


def test_the_vault_keys_are_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert VAULT_ENV_KEYS == ("SECRET_PROVIDER", "VAULT_ADDR", "VAULT_TOKEN")
    monkeypatch.setenv("SECRET_PROVIDER", "VAULT")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.org:8200")
    monkeypatch.setenv("VAULT_TOKEN", _TOKEN)
    IsolatedSettings(**VALID_SETTINGS_KWARGS)


def test_an_empty_vault_value_counts_as_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in VAULT_ENV_KEYS:
        monkeypatch.setenv(key, "")
    IsolatedSettings(**VALID_SETTINGS_KWARGS)


@pytest.mark.parametrize(
    ("key", "value", "rule"),
    [
        ("SECRET_PROVIDER", _PROBE, "SECRET_PROVIDER must be env or vault"),
        ("VAULT_ADDR", f"ftp://{_PROBE}", "VAULT_ADDR must be an http(s) URL"),
        ("VAULT_ADDR", f"https://u:{_PROBE}@vault", "VAULT_ADDR must not carry"),
        ("VAULT_TOKEN", "hvs.Ab1-short", "VAULT_TOKEN must be a valid secret key"),
        ("VAULT_TOKEN", f"{_PROBE}!", "VAULT_TOKEN must be a valid secret key"),
        ("VAULT_TOKEN", f"x\n{_PROBE}", "VAULT_TOKEN"),
    ],
)
def test_a_malformed_vault_value_is_refused(
    monkeypatch: pytest.MonkeyPatch, key: str, value: str, rule: str
) -> None:
    monkeypatch.setenv(key, value)
    message = _refusal()
    assert message.count(VAULT_SETTING_ERROR) == 1
    assert rule in message


def test_a_vault_placeholder_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAULT_TOKEN", "changethis")
    assert "Placeholder value 'changethis' in VAULT_TOKEN" in _refusal()


def test_plain_http_vault_needs_the_opt_in_in_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_ADDR", "http://vault.example.org:8200")
    monkeypatch.setenv("SECRET_PROVIDER", _PROBE)
    message = _refusal()
    assert "SECRET_PROVIDER must be env or vault; VAULT_ADDR uses plain" in message

    monkeypatch.setenv("SECRET_PROVIDER", "vault")
    monkeypatch.setenv("ALLOW_INTERNAL_HTTP", "True")
    IsolatedSettings(**VALID_SETTINGS_KWARGS)
    monkeypatch.setenv("VAULT_ADDR", "http://vault:8200")  # single-label host
    monkeypatch.delenv("ALLOW_INTERNAL_HTTP")
    IsolatedSettings(**VALID_SETTINGS_KWARGS)


def _vault_sources(monkeypatch: pytest.MonkeyPatch, hvac: MagicMock) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_PROVIDER", "vault")
    with patch.dict(sys.modules, {"hvac": hvac}):
        CommonSettings.settings_customise_sources(
            CommonSettings, MagicMock(), MagicMock(), MagicMock(), MagicMock()
        )


def test_vault_is_not_contacted_with_a_refused_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_ADDR", "http://vault.example.org:8200")
    monkeypatch.setenv("VAULT_TOKEN", _TOKEN)
    hvac = MagicMock()
    with pytest.raises(ValueError, match="VAULT_ADDR uses plain http://"):
        _vault_sources(monkeypatch, hvac)
    hvac.Client.assert_not_called()


def test_a_token_file_is_checked_before_vault_is_contacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_ADDR", "http://vault:8200")
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    hvac = MagicMock()
    with patch("auth_sdk_m8.core.config.Path") as path_cls:
        path_cls.return_value.is_file.return_value = True
        path_cls.return_value.read_text.return_value = f"{_PROBE}!"
        with pytest.raises(ValueError) as exc_info:
            _vault_sources(monkeypatch, hvac)
    assert "VAULT_TOKEN must be a valid secret key" in str(exc_info.value)
    assert _PROBE not in str(exc_info.value)
    hvac.Client.assert_not_called()


def test_no_vault_source_without_the_vault_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_PROVIDER", "env")
    sources = CommonSettings.settings_customise_sources(
        CommonSettings, MagicMock(), MagicMock(), MagicMock(), MagicMock()
    )
    assert len(sources) == 5
