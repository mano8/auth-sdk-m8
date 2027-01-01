"""The settings audit helper and its published vector file.

Covers:
- the packaged vector file: every class, the universal vectors, expansion,
  schema and class-set checks;
- the SDK's own classes pass every audit (SV-S2, SV-S3, SV-S5, SV-S6),
  including a consumer composition with both mixins;
- each finding type fires on a class built to break it.
"""

import json
import os
from collections.abc import Callable
from functools import partial
from typing import Annotated, Any, ClassVar, List, Optional, Tuple
from urllib.parse import quote, quote_plus

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr, field_validator, model_validator
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core import config
from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.core.consumer import ConsumerAuthMixin
from auth_sdk_m8.core.env_keys import UNKNOWN_ENV_KEY_ERROR
from auth_sdk_m8.core.setting_classes import (
    SETTING_CLASSES,
    host,
    identifier,
    secret_material,
    secret_transport,
)
from auth_sdk_m8.observability.settings import ObservabilitySettingsMixin
from auth_sdk_m8.testing.settings_audit import (
    SETTINGS_VECTORS_SCHEMA_VERSION,
    VAULT_SETTING_ERROR,
    AuditFinding,
    EnvironmentVector,
    SettingsVector,
    assert_settings_audit,
    audit_classification,
    audit_environment,
    audit_instance,
    audit_settings,
    audit_vectors,
    load_environment_vectors,
    load_settings_vectors,
    parse_environment_vectors,
    parse_settings_vectors,
)
from tests.conftest import VALID_SETTINGS_KWARGS, IsolatedSettings

_KEY_A = "Audita-1234_AAA-audita-abcdef-ghijkl-mnopqr"
_KEY_B = "Auditb-5678_BBB-auditb-abcdef-ghijkl-mnopqr"


# ── the vector file ───────────────────────────────────────────────────────────


def test_packaged_vectors_cover_every_class() -> None:
    vectors = load_settings_vectors()
    assert set(vectors) == SETTING_CLASSES
    for name, entries in vectors.items():
        ids = [v.id for v in entries]
        assert ids[:4] == [
            "placeholder-exact",
            "placeholder-upper",
            "placeholder-derived",
            "placeholder-embedded",
        ], name
        assert len(ids) == len(set(ids)), name


def test_repeat_entries_are_expanded() -> None:
    oversize = {v.id: v for v in load_settings_vectors()["url"]}["oversize"]
    assert oversize.value.startswith("https://host.example/")
    assert len(oversize.value) == len("https://host.example/") + 10240


def _raw(**overrides: Any) -> str:
    payload = {
        "schema_version": SETTINGS_VECTORS_SCHEMA_VERSION,
        "universal": [],
        "classes": {name: [] for name in SETTING_CLASSES},
        **overrides,
    }
    return json.dumps(payload)


def test_parse_refuses_an_unknown_schema_version() -> None:
    with pytest.raises(ValueError, match="unsupported settings vector schema version"):
        parse_settings_vectors(_raw(schema_version="99"))


def test_parse_refuses_a_partial_class_set() -> None:
    with pytest.raises(ValueError, match="exactly the known setting classes"):
        parse_settings_vectors(_raw(classes={"bool": []}))


def test_parse_minimal_file() -> None:
    raw = _raw(universal=[{"id": "u", "value": "x", "echo_check": False}])
    parsed = parse_settings_vectors(raw)
    assert parsed["bool"] == [SettingsVector("u", "x", False)]


# ── the SDK's own classes pass ────────────────────────────────────────────────


def test_common_settings_pass_every_audit() -> None:
    assert audit_settings(IsolatedSettings, VALID_SETTINGS_KWARGS) == []


class _Consumer(ObservabilitySettingsMixin, ConsumerAuthMixin, IsolatedSettings):
    """How a consumer composes the SDK classes and extends the lists."""

    secret_fields: ClassVar[List[str]] = [
        *CommonSettings.secret_fields,
        "PRIVATE_API_SECRET",
    ]
    secret_keys: ClassVar[List[str]] = [
        *CommonSettings.secret_keys,
        "PRIVATE_API_SECRET",
    ]


_CONSUMER_KWARGS = {
    **VALID_SETTINGS_KWARGS,
    "AUTH_SERVICE_ROLE": "consumer",
    "TOKEN_MODE": "stateful",
    "INTROSPECTION_URL": "http://auth_user_service:8000/user/private/v1/jti-status",
    "PRIVATE_API_SECRET": _KEY_A,
}


def test_a_consumer_composition_passes_every_audit() -> None:
    assert_settings_audit(_Consumer, _CONSUMER_KWARGS)


# ── each finding fires ────────────────────────────────────────────────────────


class _Broken(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    UNCLASSIFIED: str = "x"
    DOUBLE: Annotated[Annotated[str, host()], identifier(r"[a-z]+", "name")] = "x"
    PLAIN_SECRET: Annotated[Optional[str], secret_transport(optional=True)] = None
    secret_fields: ClassVar[List[str]] = ["NOT_A_FIELD"]
    passwords: ClassVar[List[str]] = []


def test_classification_findings() -> None:
    findings = {(f.check, f.field) for f in audit_classification(_Broken)}
    assert ("classification", "UNCLASSIFIED") in findings
    assert ("classification", "DOUBLE") in findings
    assert ("secret-type", "PLAIN_SECRET") in findings
    assert ("secret-lists", "secret_fields") in findings
    assert ("secret-lists", "passwords") not in findings


class _Leaky(BaseModel):
    A: Annotated[SecretStr, secret_transport()]
    B: Annotated[SecretStr, secret_transport()]

    def __repr__(self) -> str:
        return f"_Leaky({self.A.get_secret_value()})"


def test_instance_findings() -> None:
    findings = audit_instance(_Leaky(A=_KEY_A, B=_KEY_A))
    assert AuditFinding("redaction", "A", "the value appears in a dump") in findings
    assert AuditFinding("distinct", "B", "shares its value with A") in findings
    assert audit_instance(_Leaky(A=_KEY_A, B=_KEY_B)) == [
        AuditFinding("redaction", "A", "the value appears in a dump")
    ]


@pytest.mark.parametrize(
    "encode",
    [
        quote,
        partial(quote, safe=""),
        quote_plus,
        lambda raw: json.dumps(raw, ensure_ascii=False)[1:-1],
    ],
    ids=["quote", "quote-safe-none", "quote_plus", "json"],
)
def test_redaction_finds_an_encoded_secret(encode: Callable[[str], str]) -> None:
    """A secret rebuilt into another string, such as a URI, is still found."""
    raw = 'Aa1!/ "\\x'
    assert encode(raw) != raw

    class _Encoded(BaseModel):
        A: Annotated[SecretStr, secret_material(r"[ -~]{8,64}", "printable text")]

        def __repr__(self) -> str:
            return f"_Encoded({encode(self.A.get_secret_value())})"

    assert audit_instance(_Encoded(A=raw)) == [
        AuditFinding("redaction", "A", "the value appears in a dump")
    ]


class _Permissive(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    NAME: Annotated[str, identifier(r".+", "anything", max_length=100_000)] = "x"


def test_vector_finding_when_a_class_accepts_a_vector() -> None:
    findings = audit_vectors(_Permissive, {}, fields=["NAME"])
    accepted = {f.detail for f in findings if f.check == "vector"}
    assert "accepted shell-subst" in accepted
    assert "accepted oversize" in accepted


class _Echoing(BaseModel):
    NAME: Annotated[str, identifier(r"[a-z]+", "name")] = "x"

    @field_validator("NAME", mode="before")
    @classmethod
    def _echo(cls, value: Any) -> Any:
        if isinstance(value, str) and "$" in value:
            raise ValueError(f"bad name {value}")
        return value


def test_echo_finding_when_a_refusal_repeats_the_value() -> None:
    findings = audit_vectors(_Echoing, {})
    assert AuditFinding("echo", "NAME", "shell-subst is repeated") in findings


def test_custom_vectors_and_unclassified_fields_are_skipped() -> None:
    vectors = {"identifier": [SettingsVector("ok", "abc", False)]}
    findings = audit_vectors(_Broken, {}, vectors=vectors)
    assert findings == []


def test_assert_settings_audit_lists_every_finding() -> None:
    with pytest.raises(AssertionError) as exc_info:
        assert_settings_audit(_Broken, {})
    message = str(exc_info.value)
    assert "settings audit failed for _Broken" in message
    assert "[classification] UNCLASSIFIED" in message


# ── the environment vectors (SV-Q4) ───────────────────────────────────────────


def test_the_vault_marker_matches_config() -> None:
    assert VAULT_SETTING_ERROR == config.VAULT_SETTING_ERROR


def test_packaged_environment_vectors() -> None:
    vectors = load_environment_vectors()
    ids = [v.id for v in vectors]
    assert len(ids) == len(set(ids))
    assert {v.form for v in vectors if v.form} == {
        "namespace",
        "delete",
        "transpose",
        "suffix",
        "file",
    }
    assert {v.expect for v in vectors} == {"refused", "allowed", "file_source"}


def _env_raw(vectors: List[Any]) -> str:
    return _raw(environment={"default_value": "d", "vectors": vectors})


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "both", "key": "A", "form": "delete", "expect": "refused"},
        {"id": "neither", "expect": "refused"},
        {"id": "form", "form": "rot13", "expect": "refused"},
        {"id": "expect", "key": "A", "expect": "maybe"},
    ],
)
def test_parse_refuses_a_malformed_environment_vector(entry: Any) -> None:
    with pytest.raises(ValueError, match="environment vector"):
        parse_environment_vectors(_env_raw([{**entry, "echo_check": True}]))


def test_parse_environment_vectors_default_value() -> None:
    entry = {"id": "k", "key": "A", "expect": "allowed", "echo_check": False}
    assert parse_environment_vectors(_env_raw([entry])) == [
        EnvironmentVector("k", "A", None, "d", "allowed", False)
    ]


class _FullSources(CommonSettings):
    """The default sources, the ``_FILE`` source included."""

    model_config = SettingsConfigDict(env_file=None)


def test_a_class_with_the_file_source_passes_the_environment_audit() -> None:
    assert audit_environment(_FullSources, VALID_SETTINGS_KWARGS) == []


class _Unchecked(IsolatedSettings):
    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_env_keys(cls, data: Any) -> Any:
        return data


def test_environment_findings_when_the_check_is_missing() -> None:
    details = {f.detail for f in audit_environment(_Unchecked, VALID_SETTINGS_KWARGS)}
    assert {
        "accepted namespace",
        "accepted first-token-delete",
        "accepted first-token-transpose",
        "accepted single-token-suffix",
        "accepted file-indirection",
        "accepted secret-provider-unknown",
        "accepted vault-token-short",
    } <= details


class _Noisy(IsolatedSettings):
    RESERVED_ENV_PREFIXES: ClassVar[Tuple[str, ...]] = ("M8_RES_",)

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_env_keys(cls, data: Any) -> Any:
        if "M8_PROBE" in os.environ:
            raise ValueError(f"bad value {os.environ['M8_PROBE']}")
        if "M8_HOST" in os.environ or "M8_RES_M8_AUDIT" in os.environ:
            raise ValueError(f"{UNKNOWN_ENV_KEY_ERROR}: refused")
        return data


def test_environment_findings_for_echo_unnamed_and_over_refusal() -> None:
    vectors = [
        EnvironmentVector("probe", "M8_PROBE", None, "probe-5d1c9a", "refused", True),
        EnvironmentVector("host", "M8_HOST", None, "1", "allowed", False),
    ]
    findings = audit_environment(_Noisy, VALID_SETTINGS_KWARGS, vectors=vectors)
    assert findings == [
        AuditFinding("environment", "M8_PROBE", "probe does not name the key"),
        AuditFinding("echo", "M8_PROBE", "probe is repeated"),
        AuditFinding("environment", "M8_HOST", "refused host"),
        AuditFinding("environment", "M8_RES_M8_AUDIT", "refused a reserved-prefix key"),
    ]


class _ClashingPrefix(IsolatedSettings):
    RESERVED_ENV_PREFIXES: ClassVar[Tuple[str, ...]] = ("db_",)


def test_a_field_under_a_reserved_prefix_is_a_finding() -> None:
    findings = audit_classification(_ClashingPrefix)
    assert (
        AuditFinding(
            "reserved-prefix", "DB_PASSWORD", "starts with a reserved env prefix"
        )
        in findings
    )
    assert audit_environment(_ClashingPrefix, VALID_SETTINGS_KWARGS, vectors=[]) == []


class _Doubled(BaseModel):
    AAAA_B: str = "x"


class _Single(BaseModel):
    ABC: str = "x"


def test_forms_skip_declared_and_underivable_keys() -> None:
    vectors = [
        EnvironmentVector(form, None, form, "v", "refused", True)
        for form in ("namespace", "transpose", "suffix")
    ]
    # transpose derives the declared AAAA_B; neither class has the other forms.
    assert audit_environment(_Doubled, {}, vectors=vectors[1:2]) == []
    assert audit_environment(_Doubled, {}, vectors=vectors[2:]) == []
    assert audit_environment(_Single, {}, vectors=vectors[:1]) == []
    assert audit_environment(_Single, {}, vectors=vectors[2:]) == [
        AuditFinding("environment", "ABCX", "accepted suffix")
    ]
