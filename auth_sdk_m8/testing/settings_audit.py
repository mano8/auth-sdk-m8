"""Settings audit helper (settings-validation plan, SV-S2, SV-S3, SV-S5, SV-S6).

Every service runs it over its own settings class in its test suite::

    from auth_sdk_m8.testing.settings_audit import assert_settings_audit

    def test_settings_audit() -> None:
        assert_settings_audit(Settings, VALID_SETTINGS_KWARGS)

It reports:

* ``classification`` (SV-S2): a field with no validation class, or more than
  one;
* ``secret-type`` (SV-S3): a secret-class field that is not a ``SecretStr``;
* ``secret-lists`` (SV-S3, SV-F2): ``secret_fields``, ``secret_keys`` or
  ``passwords`` that differ from the classification;
* ``redaction`` (SV-S3): a secret value visible in ``repr``, ``str`` or a
  dump of a valid instance;
* ``distinct`` (SV-S3): two secret fields of the valid instance sharing a
  value;
* ``vector`` (SV-S5): a malicious vector of a field's class that the class
  accepted;
* ``echo`` (SV-S6): a refusal that repeats the refused value.

The vector set is the packaged ``settings_vectors.json``
(:func:`load_settings_vectors`). It is published, so a settings class outside
the SDK can be tested against the same vectors.
"""

from __future__ import annotations

import json
import typing
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib import resources
from typing import Any, Final

from pydantic import BaseModel, SecretStr, ValidationError

from auth_sdk_m8.core.setting_classes import (
    SECRET_CLASSES,
    SETTING_CLASSES,
    fields_of_class,
    setting_class_of,
    setting_classes_of,
)

#: Schema version of the vector file this SDK release publishes.
SETTINGS_VECTORS_SCHEMA_VERSION: Final[str] = "1"

_DATA_PACKAGE: Final[str] = "auth_sdk_m8.testing"
_DATA_FILENAME: Final[str] = "settings_vectors.json"
_LISTS: Final[dict[str, tuple[str, ...]]] = {
    "secret_fields": tuple(sorted(SECRET_CLASSES)),
    "secret_keys": ("secret.transport",),
    "passwords": ("secret.password",),
}


@dataclass(frozen=True)
class AuditFinding:
    """One audit failure. ``detail`` never holds a secret or vector value."""

    check: str
    field: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.check}] {self.field}: {self.detail}"


@dataclass(frozen=True)
class SettingsVector:
    """A malicious value that every field of its class must refuse."""

    id: str
    value: Any
    echo_check: bool


# ── the vector file ───────────────────────────────────────────────────────────


def _parse_vector(entry: Mapping[str, Any]) -> SettingsVector:
    if "repeat" in entry:
        prefix, char, count = entry["repeat"]
        value: Any = f"{prefix}{char * int(count)}"
    else:
        value = entry["value"]
    return SettingsVector(str(entry["id"]), value, bool(entry["echo_check"]))


def parse_settings_vectors(raw: str) -> dict[str, list[SettingsVector]]:
    """Parse the vector file *raw* into vectors per class.

    The universal vectors are added to every class.

    Raises:
        ValueError: The schema version is not supported, or a class is
            missing or unknown.
    """
    payload = json.loads(raw)
    if payload.get("schema_version") != SETTINGS_VECTORS_SCHEMA_VERSION:
        raise ValueError(
            "unsupported settings vector schema version "
            f"{payload.get('schema_version')!r}; expected "
            f"{SETTINGS_VECTORS_SCHEMA_VERSION!r}"
        )
    classes: Mapping[str, Any] = payload["classes"]
    if set(classes) != SETTING_CLASSES:
        raise ValueError("the vector file must list exactly the known setting classes")
    universal = [_parse_vector(e) for e in payload["universal"]]
    return {
        name: universal + [_parse_vector(e) for e in entries]
        for name, entries in classes.items()
    }


def load_settings_vectors() -> dict[str, list[SettingsVector]]:
    """Load the packaged vector file (see :func:`parse_settings_vectors`)."""
    raw = resources.files(_DATA_PACKAGE).joinpath(_DATA_FILENAME).read_text("utf-8")
    return parse_settings_vectors(raw)


# ── static checks on the class ────────────────────────────────────────────────


def _is_secret_str(annotation: Any) -> bool:
    if annotation is SecretStr:
        return True
    args = [arg for arg in typing.get_args(annotation) if arg is not type(None)]
    return args == [SecretStr]


def audit_classification(cls: type[BaseModel]) -> list[AuditFinding]:
    """SV-S2 and the static half of SV-S3 for the settings class *cls*."""
    findings: list[AuditFinding] = []
    for name, info in cls.model_fields.items():
        count = len(setting_classes_of(info))
        if count != 1:
            findings.append(
                AuditFinding("classification", name, f"has {count} validation classes")
            )
    for name in fields_of_class(cls, *SECRET_CLASSES):
        if not _is_secret_str(cls.model_fields[name].annotation):
            findings.append(
                AuditFinding(
                    "secret-type", name, "a secret-class field must be SecretStr"
                )
            )
    findings.extend(_audit_lists(cls))
    return findings


def _audit_lists(cls: type[BaseModel]) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    for attribute, classes in _LISTS.items():
        declared = getattr(cls, attribute, None)
        if declared is None:
            continue
        expected = set(fields_of_class(cls, *classes))
        missing = sorted(expected - set(declared))
        extra = sorted(set(declared) - expected)
        if missing or extra:
            findings.append(
                AuditFinding(
                    "secret-lists",
                    attribute,
                    f"missing {missing}, not of its classes {extra}",
                )
            )
    return findings


# ── checks on a valid instance ────────────────────────────────────────────────


def _secret_values(settings: BaseModel) -> dict[str, str]:
    values: dict[str, str] = {}
    for name in fields_of_class(type(settings), *SECRET_CLASSES):
        value = getattr(settings, name, None)
        if isinstance(value, SecretStr):
            values[name] = value.get_secret_value()
    return values


def audit_instance(settings: BaseModel) -> list[AuditFinding]:
    """The runtime half of SV-S3 on a valid *settings* instance."""
    findings: list[AuditFinding] = []
    secrets = _secret_values(settings)
    rendered = "\n".join(
        (
            repr(settings),
            str(settings),
            str(settings.model_dump()),
            settings.model_dump_json(),
        )
    )
    for name, raw in secrets.items():
        if raw and raw in rendered:
            findings.append(
                AuditFinding("redaction", name, "the value appears in a dump")
            )
    owners: dict[str, str] = {}
    for name, raw in secrets.items():
        if raw in owners:
            findings.append(
                AuditFinding("distinct", name, f"shares its value with {owners[raw]}")
            )
        owners.setdefault(raw, name)
    return findings


def _refusal(cls: type[BaseModel], kwargs: Mapping[str, Any]) -> tuple[bool, str]:
    try:
        cls(**kwargs)
    except (ValidationError, ValueError) as exc:
        return True, str(exc)
    return False, ""


def audit_vectors(
    cls: type[BaseModel],
    base_kwargs: Mapping[str, Any],
    *,
    fields: Iterable[str] | None = None,
    vectors: Mapping[str, list[SettingsVector]] | None = None,
) -> list[AuditFinding]:
    """SV-S5 and SV-S6: every class vector is refused, without echo.

    Args:
        cls: The settings class.
        base_kwargs: Keyword arguments that build a valid instance of *cls*.
        fields: The fields to probe; every classified field by default.
        vectors: Vectors per class; the packaged file by default.
    """
    vector_set = vectors if vectors is not None else load_settings_vectors()
    names = list(fields) if fields is not None else list(cls.model_fields)
    findings: list[AuditFinding] = []
    for name in names:
        class_name = setting_class_of(cls.model_fields[name])
        for vector in vector_set.get(class_name or "", []):
            refused, message = _refusal(cls, {**base_kwargs, name: vector.value})
            if not refused:
                findings.append(AuditFinding("vector", name, f"accepted {vector.id}"))
            elif vector.echo_check and str(vector.value) in message:
                findings.append(AuditFinding("echo", name, f"{vector.id} is repeated"))
    return findings


def audit_settings(
    cls: type[BaseModel], base_kwargs: Mapping[str, Any]
) -> list[AuditFinding]:
    """Run every audit on *cls*, built from *base_kwargs*."""
    findings = audit_classification(cls)
    findings.extend(audit_instance(cls(**base_kwargs)))
    findings.extend(audit_vectors(cls, base_kwargs))
    return findings


def assert_settings_audit(cls: type[BaseModel], base_kwargs: Mapping[str, Any]) -> None:
    """Raise ``AssertionError`` listing every finding of :func:`audit_settings`."""
    findings = audit_settings(cls, base_kwargs)
    if findings:
        listed = "\n".join(f"  {finding}" for finding in findings)
        raise AssertionError(f"settings audit failed for {cls.__name__}:\n{listed}")


__all__ = [
    "SETTINGS_VECTORS_SCHEMA_VERSION",
    "AuditFinding",
    "SettingsVector",
    "assert_settings_audit",
    "audit_classification",
    "audit_instance",
    "audit_settings",
    "audit_vectors",
    "load_settings_vectors",
    "parse_settings_vectors",
]
