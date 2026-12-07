"""Tests for utils/profile.py: the provider-neutral OAuth profile-field rules."""

import pytest

from auth_sdk_m8.utils import (
    MAX_AVATAR_URL_LENGTH,
    MAX_FULL_NAME_LENGTH,
    ProfileFields,
    normalize_avatar_url,
    normalize_profile_fields,
    normalize_profile_name,
    normalize_token_avatar,
    normalize_token_name,
)

_HTTPS = "https://lh3.googleusercontent.com/a/abc123=s96-c"


# ---------------------------------------------------------------- name


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("\t\n", None),
        (123, None),
        ("Ada Lovelace", "Ada Lovelace"),
        ("  Ada Lovelace  ", "Ada Lovelace"),
        ("Zoë Ñúñez", "Zoë Ñúñez"),
    ],
)
def test_normalize_profile_name(raw: object, expected: object) -> None:
    assert normalize_profile_name(raw) == expected


def test_name_longer_than_column_is_cut() -> None:
    name = "a" * (MAX_FULL_NAME_LENGTH + 50)
    assert normalize_profile_name(name) == "a" * MAX_FULL_NAME_LENGTH


def test_name_cut_never_ends_in_whitespace() -> None:
    name = "a" * (MAX_FULL_NAME_LENGTH - 1) + " b"
    result = normalize_profile_name(name)
    assert result == "a" * (MAX_FULL_NAME_LENGTH - 1)


def test_name_at_column_length_is_kept() -> None:
    name = "a" * MAX_FULL_NAME_LENGTH
    assert normalize_profile_name(name) == name


# -------------------------------------------------------------- avatar


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        123,
        "not-a-url",
        "/relative/avatar.png",
        "//cdn.example.com/a.png",
        "data:image/png;base64,iVBORw0KGgo=",
        "javascript:alert(1)",
        "ftp://example.com/a.png",
        "http://example.com/a.png",
        "https://",
        "https:///a.png",
        "https://exa mple.com/a.png",
        "https://example.com/a b.png",
        " https://example.com/a.png",
        "https://example.com/a.png\n",
        "https://example.com/\x00.png",
        "https://ex%ample.com/a.png",
        "https://-example.com/a.png",
        "https://example.com:99999/a.png",
        "https://example.com:abc/a.png",
        "https://[::1/a.png",
        "https://[not-ipv6]/a.png",
    ],
)
def test_avatar_refused_becomes_none(raw: object) -> None:
    assert normalize_avatar_url(raw) is None


@pytest.mark.parametrize(
    "url",
    [
        _HTTPS,
        "https://avatars.githubusercontent.com/u/12345?v=4",
        "https://example.com",
        "https://example.com:8443/a.png",
        "https://user@example.com/a.png",
        "https://[2001:db8::1]/a.png",
        "https://127.0.0.1/a.png",
        "HTTPS://Example.COM/a.png",
    ],
)
def test_avatar_valid_https_kept_unchanged(url: str) -> None:
    assert normalize_avatar_url(url) == url


def test_avatar_http_only_when_allowed() -> None:
    url = "http://localhost:8000/a.png"
    assert normalize_avatar_url(url) is None
    assert normalize_avatar_url(url, allow_http=True) == url
    assert normalize_avatar_url(_HTTPS, allow_http=True) == _HTTPS


def test_avatar_at_limit_kept() -> None:
    base = "https://example.com/"
    url = base + "a" * (MAX_AVATAR_URL_LENGTH - len(base))
    assert len(url) == MAX_AVATAR_URL_LENGTH
    assert normalize_avatar_url(url) == url


def test_avatar_over_limit_is_none_never_truncated() -> None:
    base = "https://example.com/"
    url = base + "a" * (MAX_AVATAR_URL_LENGTH - len(base) + 1)
    assert normalize_avatar_url(url) is None


# ---------------------------------------------------------------- fields


def test_fields_missing_name_and_avatar_are_none() -> None:
    # N131: a Google account with no stored avatar or name.
    fields = normalize_profile_fields(None, "User@Example.com", None)
    assert fields == ProfileFields(name=None, email="user@example.com", avatar=None)


def test_fields_empty_strings_become_none() -> None:
    fields = normalize_profile_fields("", "user@example.com", "")
    assert fields.name is None
    assert fields.avatar is None


def test_fields_values_kept() -> None:
    fields = normalize_profile_fields(" Ada ", " Ada@Example.com ", _HTTPS)
    assert fields == ProfileFields(name="Ada", email="ada@example.com", avatar=_HTTPS)


def test_fields_allow_http_passes_through() -> None:
    url = "http://localhost/a.png"
    assert normalize_profile_fields(None, "a@b.co", url).avatar is None
    assert normalize_profile_fields(None, "a@b.co", url, allow_http=True).avatar == url


@pytest.mark.parametrize("email", [None, "", "   "])
def test_fields_missing_email_raises(email: object) -> None:
    with pytest.raises(ValueError, match="email"):
        normalize_profile_fields("Ada", email, None)  # type: ignore[arg-type]


def test_fields_every_value_is_none_or_non_empty_string() -> None:
    fields = normalize_profile_fields("  ", "a@b.co", "  ")
    for value in fields:
        assert value is None or (isinstance(value, str) and value)


# ── Token-side normalizers (C4) ─────────────────────────────────────────────


def test_normalize_token_avatar_accepts_http_and_https() -> None:
    assert normalize_token_avatar("http://h.example/a.png") == "http://h.example/a.png"
    assert (
        normalize_token_avatar("https://h.example/a.png") == "https://h.example/a.png"
    )
    assert normalize_token_avatar("") is None
    assert normalize_token_avatar(None) is None


def test_normalize_token_name_never_raises() -> None:
    assert normalize_token_name(123) is None
    assert normalize_token_name(" Bo ") == "Bo"
