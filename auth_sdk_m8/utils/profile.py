"""Provider-neutral rules for the profile fields an OAuth sign-in hands out.

Every OAuth provider reports a display name, an email and sometimes a picture
URL, each in its own shape: Google's ``picture`` may be absent, GitHub's
``name`` may be ``null``, Microsoft and Apple give no picture URL at all. The
issuer copies these fields into the payload a client exchanges for its
session, and into every access token a consumer parses.

The contract every provider adapter meets is that **each user field is a value
the client schema accepts, or ``None``**. An empty string is never sent: a
client that validates ``avatar`` as a URL refuses ``""`` and drops the whole
sign-in. A cosmetic field that does not meet its rule becomes ``None``; it is
never truncated into a different value, and it never fails the sign-in.

The limits follow the issuer's columns (``full_name`` 100, ``avatar`` 255) and
the clients' schemas (``avatar`` at most 255 characters, a parseable URL).

The same rules apply to the ``full_name`` and ``avatar`` claims of every access
token, on the issuer when it signs and on each consumer when it parses
(:func:`normalize_token_name`, :func:`normalize_token_avatar`). There they
**normalize and never reject**: a token signed by an older issuer with
``avatar: ""`` parses with ``None``, so no consumer refuses a valid session
over a cosmetic field.
"""

import ipaddress
import re
from typing import NamedTuple, Optional, TypeGuard
from urllib.parse import urlsplit

from auth_sdk_m8.utils.email import normalize_email

#: Longest display name kept; a longer one is cut (a cut name is still a name).
MAX_FULL_NAME_LENGTH = 100
#: Longest avatar URL kept; a longer one becomes ``None`` (a cut URL is not).
MAX_AVATAR_URL_LENGTH = 255

# A DNS host name as ``urlsplit`` reports it (already lower-cased): ASCII
# letters, digits, dots and hyphens, starting and ending with a letter or digit.
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


class ProfileFields(NamedTuple):
    """The normalized user fields of an OAuth sign-in."""

    name: Optional[str]
    email: str
    avatar: Optional[str]


def normalize_profile_name(name: object) -> Optional[str]:
    """Return a display name the clients accept, or ``None``.

    Strips surrounding whitespace; an empty or non-string value becomes
    ``None``; a name longer than :data:`MAX_FULL_NAME_LENGTH` is cut to it.

    Args:
        name: The provider's display name, if any.

    Returns:
        The stripped, bounded name, or ``None``.
    """
    if not isinstance(name, str):
        return None
    stripped = name.strip()
    if not stripped:
        return None
    return stripped[:MAX_FULL_NAME_LENGTH].rstrip()


def _has_valid_host(hostname: Optional[str]) -> bool:
    """Return whether *hostname* is a DNS name or a bracketed IP literal."""
    if not hostname:
        return False
    if _HOSTNAME_RE.fullmatch(hostname):
        return True
    try:
        ipaddress.IPv6Address(hostname)
    except ValueError:
        return False
    return True


def _is_bounded_url_text(value: object) -> TypeGuard[str]:
    """Return whether *value* can be an avatar URL's text.

    A non-empty string of at most :data:`MAX_AVATAR_URL_LENGTH` characters
    with no whitespace or control character.
    """
    if not isinstance(value, str) or not 0 < len(value) <= MAX_AVATAR_URL_LENGTH:
        return False
    return all(c.isprintable() and not c.isspace() for c in value)


def _scheme_and_host(url: str) -> Optional[tuple[str, Optional[str]]]:
    """Return *url*'s scheme and hostname, or ``None`` when it does not parse.

    An invalid port or a malformed IPv6 literal does not parse.
    """
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError on an invalid port
    except ValueError:
        return None
    return parts.scheme, parts.hostname


def normalize_avatar_url(avatar: object, *, allow_http: bool = False) -> Optional[str]:
    """Return an avatar URL the clients accept, or ``None``.

    Only an absolute ``https`` URL (``http`` too when *allow_http*) with a
    valid host, no whitespace or control character, and at most
    :data:`MAX_AVATAR_URL_LENGTH` characters is kept, unchanged. Anything else
    (``""``, a relative URL, ``data:`` or ``javascript:``, an over-long URL)
    becomes ``None``. A URL is never truncated: a cut URL is a different one.

    Args:
        avatar: The provider's picture URL, if any.
        allow_http: Also accept ``http``; for a local development issuer only.

    Returns:
        The URL as given, or ``None``.
    """
    if not _is_bounded_url_text(avatar):
        return None
    parsed = _scheme_and_host(avatar)
    if parsed is None:
        return None
    scheme, hostname = parsed
    schemes = ("https", "http") if allow_http else ("https",)
    if scheme not in schemes or not _has_valid_host(hostname):
        return None
    return avatar


def normalize_profile_fields(
    name: object,
    email: Optional[str],
    avatar: object,
    *,
    allow_http: bool = False,
) -> ProfileFields:
    """Return the user fields of an OAuth sign-in, each acceptable or ``None``.

    The one producer of the ``user`` object an issuer hands to a client after
    an OAuth sign-in, for every provider:

    - ``name``: see :func:`normalize_profile_name`;
    - ``avatar``: see :func:`normalize_avatar_url`;
    - ``email``: normalized (:func:`~auth_sdk_m8.utils.email.normalize_email`)
      and required. A provider that returns no email never reaches this point
      (the sign-in is refused before any account work), so a missing one is a
      server error here, never a payload a client rejects.

    Args:
        name: The display name, if any.
        email: The account's email address.
        avatar: The picture URL, if any.
        allow_http: Accept ``http`` avatars; for a local development issuer.

    Returns:
        The normalized :class:`ProfileFields`.

    Raises:
        ValueError: *email* is missing or empty.
    """
    normalized_email = normalize_email(email) if isinstance(email, str) else ""
    if not normalized_email:
        raise ValueError("an OAuth sign-in needs an email address")
    return ProfileFields(
        name=normalize_profile_name(name),
        email=normalized_email,
        avatar=normalize_avatar_url(avatar, allow_http=allow_http),
    )


def normalize_token_name(name: object) -> Optional[str]:
    """Return a token's ``full_name`` claim normalized; never raise.

    The rule of :func:`normalize_profile_name`, for the ``before`` validators
    of the token and user schemas.

    Args:
        name: The claim as decoded, of any type.

    Returns:
        The stripped, bounded name, or ``None``.
    """
    return normalize_profile_name(name)


def normalize_token_avatar(avatar: object) -> Optional[str]:
    """Return a token's ``avatar`` claim normalized; never raise.

    The rule of :func:`normalize_avatar_url` with ``http`` accepted: the issuer
    stores ``http`` and ``https`` avatars a user sets on their profile, and a
    consumer must not drop one the issuer signed. ``""``, a relative URL,
    ``data:``, ``javascript:`` and a URL over :data:`MAX_AVATAR_URL_LENGTH`
    characters become ``None``.

    Args:
        avatar: The claim as decoded, of any type.

    Returns:
        The URL as given, or ``None``.
    """
    return normalize_avatar_url(avatar, allow_http=True)
