"""SV-D1 — the placeholder always fails.

Covers:
- find_placeholders(): every value type, nesting, paths and depth;
- assert_no_placeholders() / placeholder_error(): paths only, never values;
- CommonSettings: both passes, every source (kwargs, environment, .env,
  ``<FIELD>_FILE``, the secrets directory, a Vault-style source, code
  defaults), every environment, and a parse-failing field type.
"""

from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

import pytest
from pydantic import BaseModel, HttpUrl, SecretBytes, SecretStr, ValidationError
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.core.placeholders import (
    PLACEHOLDER,
    PlaceholderDepthError,
    assert_no_placeholders,
    find_placeholders,
    placeholder_error,
)
from tests.conftest import (
    PROD_KEYS,
    PROD_VALID_KEY,
    VALID_SETTINGS_KWARGS,
    IsolatedSettings,
)

_SECRET_TAIL = "Zq9-SECRET-TAIL-7x"


# ── find_placeholders: scalars ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [
        "changethis",
        "CHANGETHIS",
        "ChangeThis",
        "changethis_auth_user",
        "prefix-changethis-suffix",
        '{"svc": {"secret": "changethis"}}',
        SecretStr("changethis_x"),
        SecretBytes(b"xx-CHANGETHIS"),
        b"changethis",
        PurePosixPath("/run/secrets/changethis"),
        HttpUrl("https://changethis.example.com/"),
    ],
)
def test_scalar_with_placeholder_is_found(value: Any) -> None:
    assert find_placeholders(value, "F") == ["F"]


@pytest.mark.parametrize(
    "value",
    [
        "a-real-value",
        "change this",
        "change_this",
        SecretStr(PROD_VALID_KEY),
        b"bytes",
        Path("/opt/keys/public.pem"),
        HttpUrl("https://auth.example.com/"),
        0,
        3.5,
        True,
        None,
    ],
)
def test_scalar_without_placeholder_is_clean(value: Any) -> None:
    assert find_placeholders(value, "F") == []


class _Mode(Enum):
    BAD = "changethis"
    GOOD = "fine"


def test_enum_value_is_inspected() -> None:
    assert find_placeholders(_Mode.BAD, "F") == ["F"]
    assert find_placeholders(_Mode.GOOD, "F") == []


class _Opaque:
    def __str__(self) -> str:
        return "opaque-changethis"


def test_other_scalars_render_through_str() -> None:
    assert find_placeholders(_Opaque(), "F") == ["F"]


# ── find_placeholders: containers ─────────────────────────────────────────────


def test_mapping_paths_name_identifier_keys() -> None:
    value = {"media-service": {"secret": "changethis", "scopes": ["introspection"]}}
    assert find_placeholders(value, "PRIVATE_API_CONSUMERS") == [
        "PRIVATE_API_CONSUMERS.media-service.secret"
    ]


def test_mapping_keys_that_are_not_identifiers_are_indexed() -> None:
    value = {"ok": "x", "bad key; $(id)": "changethis"}
    assert find_placeholders(value, "M") == ["M[key 1]"]


def test_mapping_key_holding_the_placeholder_is_reported_by_index() -> None:
    value = {"fine": "x", "changethis-client": "real"}
    assert find_placeholders(value, "M") == ["M[key 1]"]


def test_sequences_and_sets_are_indexed() -> None:
    assert find_placeholders(["a", "changethis"], "L") == ["L[1]"]
    assert find_placeholders(("changethis",), "T") == ["T[0]"]
    assert find_placeholders({"changethis"}, "S") == ["S[0]"]
    assert find_placeholders(frozenset({"changethis"}), "S") == ["S[0]"]


class _Inner(BaseModel):
    token: SecretStr
    note: str = "fine"


class _Outer(BaseModel):
    inner: _Inner
    items: List[_Inner] = []


def test_models_are_walked_by_field() -> None:
    value = _Outer(
        inner=_Inner(token=SecretStr("changethis")),
        items=[
            _Inner(token=SecretStr("ok")),
            _Inner(token=SecretStr("x"), note="changethis"),
        ],
    )
    assert find_placeholders(value, "CFG") == ["CFG.inner.token", "CFG.items[1].note"]


def test_depth_beyond_the_limit_is_refused() -> None:
    value: Any = "changethis"
    for _ in range(40):
        value = [value]
    with pytest.raises(PlaceholderDepthError, match="nests deeper than 32"):
        find_placeholders(value, "DEEP")


def test_depth_at_the_limit_is_walked() -> None:
    value: Any = "changethis"
    for _ in range(32):
        value = [value]
    assert find_placeholders(value, "D") == ["D" + "[0]" * 32]


# ── assert_no_placeholders / placeholder_error ────────────────────────────────


def test_assert_no_placeholders_passes_clean_values() -> None:
    assert_no_placeholders({"A": "x", "B": {"c": ["d"]}, "N": 3})


def test_refusal_names_paths_never_values() -> None:
    with pytest.raises(ValueError) as exc_info:
        assert_no_placeholders(
            {
                "B_FIELD": f"changethis{_SECRET_TAIL}",
                "A_FIELD": {"svc": f"{_SECRET_TAIL}changethis"},
            }
        )
    msg = str(exc_info.value)
    assert "A_FIELD.svc, B_FIELD" in msg
    assert _SECRET_TAIL not in msg
    assert PLACEHOLDER in msg


def test_placeholder_error_deduplicates_and_sorts() -> None:
    err = placeholder_error(["B", "A", "B"])
    assert "in A, B." in str(err)


# ── CommonSettings: both passes, every source ─────────────────────────────────


def _error_text(exc: pytest.ExceptionInfo[ValidationError]) -> str:
    return str(exc.value)


@pytest.mark.parametrize("environment", ["local", "development", "staging"])
def test_no_environment_is_exempt(environment: str) -> None:
    with pytest.raises(ValidationError) as exc_info:
        IsolatedSettings(
            **{
                **VALID_SETTINGS_KWARGS,
                "ENVIRONMENT": environment,
                "DB_USER": "changethis_user",
            }
        )
    assert "Placeholder value 'changethis' in DB_USER" in _error_text(exc_info)


def test_production_is_not_exempt() -> None:
    kwargs = {
        **VALID_SETTINGS_KWARGS,
        "ENVIRONMENT": "production",
        "SECRET_KEY": PROD_KEYS["SECRET_KEY"],
        "ACCESS_SECRET_KEY": PROD_KEYS["ACCESS_SECRET_KEY"],
        "REFRESH_SECRET_KEY": PROD_KEYS["REFRESH_SECRET_KEY"],
        "EVENT_SIGNING_KEY": PROD_KEYS["EVENT_SIGNING_KEY"],
        "TOKEN_ISSUER": "changethis",
    }
    with pytest.raises(ValidationError, match="in TOKEN_ISSUER"):
        IsolatedSettings(**kwargs)


@pytest.mark.parametrize(
    "field,value",
    [
        ("REFRESH_SECRET_KEY_OLD", "changethis"),
        ("ACCESS_KEY_ID", "changethis_hex_kid"),
        ("TOKEN_AUDIENCE", "https://changethis.example.com"),
        ("CONTENT_SECURITY_POLICY", "default-src changethis"),
        ("SMTP_HOST", "changethis"),
    ],
)
def test_fields_outside_secret_fields_are_covered(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match=f"in {field}"):
        IsolatedSettings(**{**VALID_SETTINGS_KWARGS, field: value})


def test_placeholder_in_a_typed_field_is_reported_before_parsing() -> None:
    """The before pass names the placeholder, not a confusing int-parse error."""
    with pytest.raises(ValidationError) as exc_info:
        IsolatedSettings(**{**VALID_SETTINGS_KWARGS, "REDIS_PORT": "changethis"})
    text = _error_text(exc_info)
    assert "Placeholder value 'changethis' in REDIS_PORT" in text
    assert "int_parsing" not in text


def test_secret_value_is_never_in_the_error() -> None:
    with pytest.raises(ValidationError) as exc_info:
        IsolatedSettings(
            **{**VALID_SETTINGS_KWARGS, "DB_PASSWORD": f"Changethis{_SECRET_TAIL}!"}
        )
    assert _SECRET_TAIL not in _error_text(exc_info)


class _WithNested(IsolatedSettings):
    REGISTRY: Dict[str, Dict[str, Any]] = {}


def test_nested_values_name_their_path() -> None:
    registry = {"media-service": {"secret": "changethis", "scopes": ["introspection"]}}
    with pytest.raises(ValidationError, match=r"in REGISTRY\.media-service\.secret"):
        _WithNested(**{**VALID_SETTINGS_KWARGS, "REGISTRY": registry})


class _WithBadDefault(IsolatedSettings):
    SERVICE_TOKEN: SecretStr = SecretStr("changethis")


def test_code_default_is_caught_by_the_after_pass() -> None:
    with pytest.raises(ValidationError, match="in SERVICE_TOKEN"):
        _WithBadDefault(**VALID_SETTINGS_KWARGS)


def test_before_pass_ignores_non_mapping_input() -> None:
    assert CommonSettings._refuse_placeholder_input("not-a-mapping") == "not-a-mapping"


class _EnvSourced(CommonSettings):
    """Reads kwargs, the *_FILE source, a .env file and the process env."""

    model_config = SettingsConfigDict(env_file=None)
    EXTRA_TOKEN: Optional[SecretStr] = None


def _base_without(*names: str) -> dict[str, Any]:
    return {k: v for k, v in VALID_SETTINGS_KWARGS.items() if k not in names}


def test_process_environment_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXTRA_TOKEN", "changethis")
    with pytest.raises(ValidationError, match="in EXTRA_TOKEN"):
        _EnvSourced(**VALID_SETTINGS_KWARGS)


def test_file_source(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret = tmp_path / "db_password"
    secret.write_text("changethis\n", encoding="utf-8")
    monkeypatch.setenv("DB_PASSWORD_FILE", str(secret))
    with pytest.raises(ValidationError, match="in DB_PASSWORD"):
        _EnvSourced(**_base_without("DB_PASSWORD"))


def test_dotenv_source(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("EXTRA_TOKEN=xx-ChangeThis-xx\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="in EXTRA_TOKEN"):
        _EnvSourced(_env_file=env_file, **VALID_SETTINGS_KWARGS)  # type: ignore[call-arg]


def test_secrets_dir_source(tmp_path: Path) -> None:
    (tmp_path / "EXTRA_TOKEN").write_text("changethis", encoding="utf-8")
    with pytest.raises(ValidationError, match="in EXTRA_TOKEN"):
        _EnvSourced(_secrets_dir=tmp_path, **VALID_SETTINGS_KWARGS)  # type: ignore[call-arg]


class _VaultLike(IsolatedSettings):
    """A Vault-style callable source below kwargs, as _build_vault_source adds."""

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: Any,
        init_settings: Any,
        env_settings: Any,
        dotenv_settings: Any,
        file_secret_settings: Any,
    ) -> tuple[Any, ...]:
        def _vault(_settings: Any = None) -> Dict[str, Any]:
            return {"REDIS_PASSWORD": "changethis"}

        return (init_settings, _vault)


def test_vault_style_source() -> None:
    with pytest.raises(ValidationError, match="in REDIS_PASSWORD"):
        _VaultLike(**_base_without("REDIS_PASSWORD"))


def test_clean_settings_still_build() -> None:
    s = IsolatedSettings(**VALID_SETTINGS_KWARGS)
    assert s.ENVIRONMENT == "local"
