"""The unknown-key check over the process environment (SV-Q4), pure module.

Covers:
- the bounded edit distance;
- each verdict: declared, ``_FILE`` with and without the source, allowed
  keys and their typos, host keys, reserved prefixes, namespace, near,
  outside every namespace;
- case handling, ordering, the message and the per-key memo.
"""

import pytest

from auth_sdk_m8.core.env_keys import (
    HOST_ENV_KEYS,
    UNKNOWN_ENV_KEY_ERROR,
    EnvKeyPolicy,
    UnknownEnvKey,
    edit_distance,
    find_unknown_env_keys,
    unknown_env_keys_message,
)

_DECLARED = ("ACCESS_SECRET_KEY", "DB_PASSWORD", "DOMAIN", "ENVIRONMENT")


def _find(*keys: str, **options: object) -> list[UnknownEnvKey]:
    kwargs: dict = {"file_source": True, **options}
    return find_unknown_env_keys(keys, _DECLARED, **kwargs)


# ── edit distance ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("DOMAIN", "DOMAIN", 0),
        ("DOMAIN", "DOMAINS", 1),
        ("ACESS", "ACCESS", 1),
        ("ENVIRONEMNT", "ENVIRONMENT", 2),
        ("ABC", "XYZ", 3),
        ("A", "ABCDEFG", 3),  # length difference alone exceeds the limit
        ("ABCDEF", "UVWXYZ", 3),  # cut off once a whole row exceeds the limit
    ],
)
def test_edit_distance_is_capped(left: str, right: str, expected: int) -> None:
    assert edit_distance(left, right) == expected


def test_edit_distance_with_a_wider_limit() -> None:
    assert edit_distance("ABCDEF", "UVWXYZ", limit=10) == 6


# ── verdicts ──────────────────────────────────────────────────────────────────


def test_declared_keys_any_case_are_allowed() -> None:
    assert _find("ACCESS_SECRET_KEY", "db_password", "Domain") == []


def test_case_sensitive_class_refuses_another_case() -> None:
    found = _find("db_password", case_sensitive=True)
    assert found == [UnknownEnvKey("db_password", "DB_PASSWORD", "namespace")]


def test_file_keys_are_allowed_with_the_file_source() -> None:
    assert _find("DB_PASSWORD_FILE") == []


def test_file_keys_are_refused_without_the_file_source() -> None:
    found = _find("DB_PASSWORD_FILE", file_source=False)
    assert found == [UnknownEnvKey("DB_PASSWORD_FILE", "DB_PASSWORD", "file")]
    assert "reads no _FILE keys; set DB_PASSWORD" in str(found[0])


def test_a_file_key_in_another_case_names_the_exact_form() -> None:
    found = _find("db_password_file")
    assert found == [UnknownEnvKey("db_password_file", "DB_PASSWORD_FILE", "near")]


def test_allowed_keys_are_exact_and_their_typos_refused() -> None:
    allowed = {"allowed": ("VAULT_ADDR",)}
    assert _find("VAULT_ADDR", **allowed) == []
    assert _find("VAULT_ADR", **allowed) == [
        UnknownEnvKey("VAULT_ADR", "VAULT_ADDR", "near")
    ]
    assert _find("vault_addr", **allowed) == [
        UnknownEnvKey("vault_addr", "VAULT_ADDR", "near")
    ]


def test_host_keys_are_allowed_in_a_namespace() -> None:
    declared = ("EMAIL_TEST_USER", "SESSION_COOKIE_SECURE")
    keys = sorted(HOST_ENV_KEYS)
    assert find_unknown_env_keys(keys, declared, file_source=True) == []
    assert find_unknown_env_keys(["SESSION_OTHER"], declared, file_source=True)


def test_reserved_prefixes_are_allowed() -> None:
    options = {"reserved_prefixes": ("db_test_",)}
    assert _find("DB_TEST_URL", **options) == []
    assert _find("DB_OTHER", **options) == [
        UnknownEnvKey("DB_OTHER", "DB_PASSWORD", "namespace")
    ]


def test_namespace_and_near_refusals() -> None:
    found = _find("DB_PASSWD", "ACESS_SECRET_KEY", "DOMAINS", "ENVIRONEMNT")
    assert found == [
        UnknownEnvKey("ACESS_SECRET_KEY", "ACCESS_SECRET_KEY", "near"),
        UnknownEnvKey("DB_PASSWD", "DB_PASSWORD", "namespace"),
        UnknownEnvKey("DOMAINS", "DOMAIN", "near"),
        UnknownEnvKey("ENVIRONEMNT", "ENVIRONMENT", "near"),
    ]


def test_keys_outside_every_namespace_are_the_accepted_residual() -> None:
    assert _find("PATH", "HOME", "FOO", "XCCESS_SECRET_KEY_LONGER") == []


def test_nearest_prefers_the_closest_then_the_first_name() -> None:
    found = find_unknown_env_keys(["AB_X"], ["AB_Y", "AB_Z"], file_source=False)
    assert found == [UnknownEnvKey("AB_X", "AB_Y", "namespace")]


# ── message and policy ────────────────────────────────────────────────────────


def test_message_names_keys_and_nearest_settings_only() -> None:
    message = unknown_env_keys_message(_find("DB_PASSWD", "DOMAINS"))
    assert message.startswith(UNKNOWN_ENV_KEY_ERROR)
    assert "DB_PASSWD (nearest setting: DB_PASSWORD); DOMAINS" in message


def test_an_unprintable_key_is_not_repeated() -> None:
    key = "DB_\x1b[31mRED"
    message = unknown_env_keys_message(_find(key))
    assert "[unprintable key] (nearest setting: DB_PASSWORD)" in message
    assert "\x1b" not in message


def test_policy_remembers_each_verdict() -> None:
    policy = EnvKeyPolicy(
        _DECLARED,
        file_source=True,
        allowed=iter(["VAULT_ADDR"]),  # an iterator is read once
        reserved_prefixes=(),
        case_sensitive=False,
    )
    first = policy.refusal("DB_PASSWD")
    assert first is not None
    assert policy.refusal("DB_PASSWD") is first
    assert policy.find(["VAULT_ADDR", "DB_PASSWD"]) == [first]
    assert policy.nearest("VAULT_ADR") == "VAULT_ADDR"
