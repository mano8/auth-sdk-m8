"""Tests for the generic issuer compatibility verdict (auth_sdk_m8.issuer)."""

import ast
import importlib
import socket
import sys
from pathlib import Path
from typing import Optional

import pytest

from auth_sdk_m8.issuer import (
    CODE_STATUS,
    IssuerCompatibility,
    IssuerFetchError,
    IssuerMetaObservation,
    display_untrusted,
    evaluate_issuer_compatibility,
)

SERVICE = "issuer-under-test"
FLOOR = ">=1.2.0,<2.0.0"
RECOMMENDED = "1.4.0"


def _meta(
    version: Optional[str] = "1.5.0",
    service: str = SERVICE,
    contract_name: str = SERVICE,
) -> IssuerMetaObservation:
    return IssuerMetaObservation(
        service=service, contract_name=contract_name, version=version
    )


def _judge(
    meta: Optional[IssuerMetaObservation] = None,
    error: Optional[IssuerFetchError] = None,
    recommended: Optional[str] = RECOMMENDED,
) -> IssuerCompatibility:
    return evaluate_issuer_compatibility(
        meta,
        expected_service=SERVICE,
        minimum_supported=FLOOR,
        recommended_minimum=recommended,
        error=error,
    )


# ── one test per code and status ─────────────────────────────────────────────


def test_compatible_at_or_above_recommended() -> None:
    verdict = _judge(_meta("1.5.0"))
    assert verdict.status == "compatible" and verdict.compatible
    assert verdict.code is None
    assert verdict.below_recommended is False
    assert verdict.observed_version == "'1.5.0'"
    assert verdict.expected == FLOOR


def test_compatible_below_recommended_is_flagged_not_refused() -> None:
    verdict = _judge(_meta("1.3.0"))
    assert verdict.status == "compatible"
    assert verdict.below_recommended is True
    assert "below the recommended" in verdict.reason


def test_no_recommended_minimum_never_flags() -> None:
    assert _judge(_meta("1.2.0"), recommended=None).below_recommended is False


@pytest.mark.parametrize("version", ["1.1.9", "2.0.0", "0.9.0", "3.1.4"])
def test_version_outside_the_floor_is_unsupported(version: str) -> None:
    verdict = _judge(_meta(version))
    assert verdict.status == "incompatible"
    assert verdict.code == "issuer-version-unsupported"
    assert not verdict.compatible


@pytest.mark.parametrize(
    ("code", "retryable", "status"),
    [
        ("issuer-unreachable", True, "unknown"),
        ("issuer-meta-invalid", False, "unknown"),
    ],
)
def test_fetch_error_maps_to_its_code_and_status(
    code: str, retryable: bool, status: str
) -> None:
    error = IssuerFetchError(code=code, retryable=retryable, reason="boom")  # type: ignore[arg-type]
    verdict = _judge(error=error)
    assert (verdict.status, verdict.code, verdict.reason) == (status, code, "boom")
    assert verdict.observed_version is None


@pytest.mark.parametrize("version", [None, ""])
def test_missing_version(version: Optional[str]) -> None:
    verdict = _judge(_meta(version))
    assert (verdict.status, verdict.code) == ("unknown", "issuer-meta-version-missing")


@pytest.mark.parametrize("version", ["latest", "1.2.x", "v1..2", "1.2.0-beta_x!"])
def test_invalid_version_never_escapes(version: str) -> None:
    verdict = _judge(_meta(version))
    assert (verdict.status, verdict.code) == ("unknown", "issuer-meta-version-missing")
    assert verdict.observed_version == repr(version)


def test_code_status_table_matches_the_contract() -> None:
    assert CODE_STATUS == {
        "issuer-unreachable": "unknown",
        "issuer-meta-invalid": "unknown",
        "issuer-meta-version-missing": "unknown",
        "issuer-identity-mismatch": "incompatible",
        "issuer-version-unsupported": "incompatible",
    }


# ── identity before version ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("service", "contract_name"),
    [
        ("sibling-service", "sibling-service"),
        (SERVICE, "sibling-service"),
        ("sibling-service", SERVICE),
    ],
)
def test_identity_mismatch_wins_over_a_passing_version(
    service: str, contract_name: str
) -> None:
    verdict = _judge(_meta("1.5.0", service=service, contract_name=contract_name))
    assert (verdict.status, verdict.code) == (
        "incompatible",
        "issuer-identity-mismatch",
    )
    assert verdict.observed_version is None


def test_identity_mismatch_wins_over_a_missing_version() -> None:
    verdict = _judge(_meta(None, service="sibling-service"))
    assert verdict.code == "issuer-identity-mismatch"


# ── pre-release and local labels (accepted, PEP 440 ordering) ────────────────


@pytest.mark.parametrize(
    ("version", "status"),
    [
        ("1.6.0rc1", "compatible"),
        ("1.5.0+build.7", "compatible"),
        ("1.2.0.post1", "compatible"),
        ("1.2.0rc1", "incompatible"),  # a pre-release of the floor is below it
        ("2.0.0rc1", "incompatible"),  # '<2.0.0' excludes pre-releases of 2.0.0
        ("1.1.9+local", "incompatible"),
    ],
)
def test_prerelease_and_local_label_versions(version: str, status: str) -> None:
    assert _judge(_meta(version)).status == status


# ── untrusted strings are capped and escaped ─────────────────────────────────


def test_hostile_version_is_capped_and_escaped() -> None:
    hostile = "9.9.9\nCRITICAL forged log line " + "x" * 10_000
    verdict = _judge(_meta(hostile))
    assert verdict.code == "issuer-meta-version-missing"
    for text in (verdict.reason, verdict.observed_version or ""):
        assert "\n" not in text
        assert len(text) < 200
    assert "chars)" in verdict.reason


def test_hostile_identity_is_capped_and_escaped() -> None:
    hostile = "evil\r\nINJECTED" + "y" * 10_000
    verdict = _judge(_meta(service=hostile, contract_name=hostile))
    assert "\n" not in verdict.reason and "\r" not in verdict.reason
    assert len(verdict.reason) < 400


def test_display_untrusted_short_value_is_repr() -> None:
    assert display_untrusted("a\nb") == "'a\\nb'"
    assert display_untrusted("x" * 70, limit=64).endswith("…(+6 chars)")


# ── caller misuse is a ValueError ────────────────────────────────────────────


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"expected_service": " "}, "expected_service"),
        ({"minimum_supported": ""}, "minimum_supported"),
        ({"minimum_supported": "not a specifier"}, "specifier"),
        ({"recommended_minimum": "not-a-version"}, "version"),
    ],
)
def test_malformed_declaration_raises(kwargs: dict[str, str], match: str) -> None:
    args: dict[str, Optional[str]] = {
        "expected_service": SERVICE,
        "minimum_supported": FLOOR,
        "recommended_minimum": RECOMMENDED,
    }
    args.update(kwargs)
    with pytest.raises(ValueError, match=match):
        evaluate_issuer_compatibility(_meta(), error=None, **args)  # type: ignore[arg-type]


def test_both_meta_and_error_raises() -> None:
    error = IssuerFetchError(code="issuer-meta-invalid", retryable=False, reason="x")
    with pytest.raises(ValueError, match="exactly one"):
        _judge(_meta(), error=error)


def test_neither_meta_nor_error_raises() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        _judge()


@pytest.mark.parametrize(
    ("code", "retryable"),
    [("issuer-unreachable", False), ("issuer-meta-invalid", True)],
)
def test_fetch_error_rejects_inconsistent_retryable(code: str, retryable: bool) -> None:
    with pytest.raises(ValueError, match="retryable"):
        IssuerFetchError(code=code, retryable=retryable, reason="x")  # type: ignore[arg-type]


def test_fetch_error_reason_is_bounded() -> None:
    error = IssuerFetchError(
        code="issuer-meta-invalid", retryable=False, reason="r" * 1000
    )
    assert len(error.reason) == 256


# ── no I/O on import or evaluation ───────────────────────────────────────────


def test_no_network_io_on_import_or_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network I/O attempted")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    for name in [m for m in sys.modules if m.startswith("auth_sdk_m8.issuer")]:
        monkeypatch.delitem(sys.modules, name)
    issuer = importlib.import_module("auth_sdk_m8.issuer")
    verdict = issuer.evaluate_issuer_compatibility(
        issuer.IssuerMetaObservation(SERVICE, SERVICE, "1.5.0"),
        expected_service=SERVICE,
        minimum_supported=FLOOR,
        recommended_minimum=None,
        error=None,
    )
    assert verdict.compatible
    assert issuer.derive_issuer_meta_url(
        "https://auth.example.com/p/.well-known/jwks.json"
    ).endswith("/p/meta")


# ── platform code carries no service identity or version data ────────────────


def _code_strings(path: Path) -> list[str]:
    """String constants in *path*, docstrings excluded."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        )
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


def test_issuer_modules_hold_no_service_identity() -> None:
    package = Path(importlib.import_module("auth_sdk_m8.issuer").__file__ or "")
    files = sorted(package.parent.glob("*.py"))
    assert len(files) == 3
    for path in files:
        for text in _code_strings(path):
            assert "fa-auth" not in text, (path.name, text)
            assert "-m8" not in text, (path.name, text)
