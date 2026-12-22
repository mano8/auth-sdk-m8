"""Validation classes for settings fields (settings-validation plan, SV-D2).

Every own field of a settings class declares exactly one validation class
next to its definition, as ``Annotated`` metadata::

    REFRESH_SECRET_KEY: Annotated[SecretStr, secret_transport()]
    DB_HOST: Annotated[str, host()]
    JWKS_CACHE_TTL_SECONDS: Annotated[int, number(1, 86400)] = 300

The marker is a :class:`SettingClass`. It carries the class's check, which
pydantic runs after the field's own parsing, so the classification drives the
validation. The classes:

* ``secret.transport`` — 32 to 4096 characters from ``[A-Za-z0-9._~-]``,
  with an upper, a lower, a digit and one of ``. _ ~ -``. A ``SecretStr``.
* ``secret.password`` — 8 to 1024 characters, with an upper, a lower, a
  digit and a symbol; no whitespace, ``$``, ``#``, quotes or backslash.
* ``secret.material`` — a declared format (:func:`secret_material`).
* ``identifier`` — a pattern per kind (:func:`identifier`).
* ``url`` — ``http`` or ``https`` only, a host, no userinfo, no fragment.
  Plain ``http`` to a dotted host also needs ``ALLOW_INTERNAL_HTTP``
  (:func:`url_needs_internal_http`, enforced by ``CommonSettings``).
* ``host`` — a host name, ``localhost`` or an IPv4 address (optional port).
* ``path`` — an absolute, normalized POSIX path.
* ``number`` — an integer with explicit bounds (:func:`number`).
* ``enum`` — a closed set, usually a ``Literal``.
* ``text`` — bounded, printable text; header values are header-safe.
* ``structured`` — a list whose members are checked.
* ``bool`` — nothing more.

Every string class refuses NUL and every other control character, and the
placeholder rule (:mod:`auth_sdk_m8.core.placeholders`) applies to every
field. Refusals name the rule, never the value. ``None`` always passes the
check (the field's type decides whether ``None`` is allowed); with
``optional=True`` a blank value is read as unset (``None``).
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Callable, Final, Optional, get_args

from pydantic import GetCoreSchemaHandler, SecretStr
from pydantic.fields import FieldInfo
from pydantic_core import core_schema

from auth_sdk_m8.schemas.shared import ValidationConstants

#: Every validation class name.
SETTING_CLASSES: Final[frozenset[str]] = frozenset(
    {
        "secret.transport",
        "secret.password",
        "secret.material",
        "identifier",
        "url",
        "host",
        "path",
        "number",
        "enum",
        "text",
        "structured",
        "bool",
    }
)
#: The classes whose fields must be ``SecretStr`` and redacted.
SECRET_CLASSES: Final[frozenset[str]] = frozenset(
    {"secret.transport", "secret.password", "secret.material"}
)

_Check = Callable[[Any], None]


def _empty_to_none(value: Any) -> Any:
    """Read a blank optional value as unset."""
    raw = value.get_secret_value() if isinstance(value, SecretStr) else value
    if isinstance(raw, str) and not raw.strip():
        return None
    return value


# eq=False: two markers of one class carry different checks (bounds,
# patterns), so they compare by identity. Equal markers would let pydantic
# reuse one field's schema for another.
@dataclass(frozen=True, eq=False)
class SettingClass:
    """The validation-class marker of a settings field.

    Args:
        name: One of :data:`SETTING_CLASSES`.
        kind: An optional sub-kind, for example ``client-id`` for an
            identifier or ``header`` for text. Informational.
        check: Raises ``ValueError`` when a (non-``None``) value breaks the
            class rule. The message never contains the value.
        optional: Read a blank value as unset (``None``) before parsing.
    """

    name: str
    kind: str = ""
    check: Optional[_Check] = None
    optional: bool = False

    def __post_init__(self) -> None:
        if self.name not in SETTING_CLASSES:
            raise ValueError(f"unknown setting class {self.name!r}")

    def _validate(self, value: Any) -> Any:
        if value is not None and self.check is not None:
            self.check(value)
        return value

    @staticmethod
    def _refuse_control_input(value: Any) -> Any:
        """Refuse control characters in the raw input, before any parsing.

        A parser may normalize them away (pydantic's ``HttpUrl`` drops CR/LF),
        so the after-check alone would accept a malformed value silently.
        """
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if isinstance(raw, str):
            _require_printable(raw)
        return value

    def __get_pydantic_core_schema__(
        self, source: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        """Wrap the field's schema with this class's check."""
        schema = handler(source)
        if self.check is not None:
            schema = core_schema.no_info_after_validator_function(
                self._validate, schema
            )
        schema = core_schema.no_info_before_validator_function(
            self._refuse_control_input, schema
        )
        if self.optional:
            schema = core_schema.no_info_before_validator_function(
                _empty_to_none, schema
            )
        return schema


# ── shared checks ─────────────────────────────────────────────────────────────

_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


def _require_printable(text_value: str) -> None:
    if _CONTROL.search(text_value):
        raise ValueError("must not contain NUL or other control characters")


def _require_length(text_value: str, low: int, high: int) -> None:
    if not low <= len(text_value) <= high:
        raise ValueError(f"must be {low} to {high} characters long")


def _secret_text(value: Any) -> str:
    return value.get_secret_value() if isinstance(value, SecretStr) else str(value)


# ── secret classes ────────────────────────────────────────────────────────────

_TRANSPORT_CHARS: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._~-]{32,4096}$")
TRANSPORT_RULE: Final[str] = (
    "must be a valid secret key: 32 to 4096 characters from A-Z a-z 0-9 "
    ". _ ~ -, with an upper, a lower, a digit and one of . _ ~ -"
)
_PASSWORD_FORBIDDEN: Final[re.Pattern[str]] = re.compile(r"[\s$#'\"`\\\x00-\x1f\x7f]")
PASSWORD_RULE: Final[str] = (
    "must be a strong password: 8 to 1024 characters with an upper, a lower, "
    "a digit and a special character; no whitespace, $, #, quotes or backslash"
)


def _has_four_classes(text_value: str, symbols: str) -> bool:
    return (
        any(c.islower() for c in text_value)
        and any(c.isupper() for c in text_value)
        and any(c.isdigit() for c in text_value)
        and any(c in symbols for c in text_value)
    )


def _check_transport(value: Any) -> None:
    raw = _secret_text(value)
    if not (_TRANSPORT_CHARS.match(raw) and _has_four_classes(raw, "._~-")):
        raise ValueError(TRANSPORT_RULE)


def _check_password(value: Any) -> None:
    raw = _secret_text(value)
    if (
        len(raw) > 1024
        or not ValidationConstants.PASSWORD_REGEX.match(raw)
        or _PASSWORD_FORBIDDEN.search(raw)
    ):
        raise ValueError(PASSWORD_RULE)


def secret_transport(optional: bool = False) -> SettingClass:
    """``secret.transport``: a transport credential or signing key."""
    return SettingClass("secret.transport", check=_check_transport, optional=optional)


def secret_password(optional: bool = False) -> SettingClass:
    """``secret.password``: a database or cache password."""
    return SettingClass("secret.password", check=_check_password, optional=optional)


def secret_material(
    pattern: str, description: str, *, optional: bool = False, max_length: int = 16384
) -> SettingClass:
    """``secret.material``: a ``SecretStr`` in a declared format.

    Args:
        pattern: A regular expression the whole value must match.
        description: The format, for the refusal message (never the value).
        optional: Read a blank value as unset.
        max_length: The longest accepted value.
    """
    compiled = re.compile(pattern)

    def _check(value: Any) -> None:
        raw = _secret_text(value)
        _require_printable(raw)
        if len(raw) > max_length or not compiled.fullmatch(raw):
            raise ValueError(f"must be {description}")

    return SettingClass("secret.material", check=_check, optional=optional)


# ── identifier / host / path / text ───────────────────────────────────────────


def identifier(
    pattern: str, kind: str, *, max_length: int = 128, optional: bool = False
) -> SettingClass:
    """``identifier`` of *kind*: values match *pattern*, 1 to *max_length* long."""
    compiled = re.compile(pattern)

    def _check(value: Any) -> None:
        text_value = str(value)
        _require_printable(text_value)
        _require_length(text_value, 1, max_length)
        if not compiled.fullmatch(text_value):
            raise ValueError(f"must be a valid {kind} identifier")

    return SettingClass("identifier", kind, check=_check, optional=optional)


def _check_host(value: Any) -> None:
    text_value = str(value)
    _require_printable(text_value)
    _require_length(text_value, 1, 253)
    if not ValidationConstants.HOST_REGEX.match(text_value):
        raise ValueError("must be a host name, localhost or an IPv4 address")


def host(optional: bool = False) -> SettingClass:
    """``host``: a host name, ``localhost`` or an IPv4 address (optional port)."""
    return SettingClass("host", check=_check_host, optional=optional)


def _check_path(value: Any) -> None:
    text_value = str(value)
    _require_printable(text_value)
    _require_length(text_value, 1, 4096)
    if not text_value.startswith("/") or posixpath.normpath(text_value) != text_value:
        raise ValueError("must be an absolute, normalized path")


def path(optional: bool = False) -> SettingClass:
    """``path``: an absolute, normalized POSIX path."""
    return SettingClass("path", check=_check_path, optional=optional)


def text(max_length: int, kind: str = "", *, optional: bool = False) -> SettingClass:
    """``text``: printable, at most *max_length* characters (``header``-safe)."""

    def _check(value: Any) -> None:
        text_value = str(value)
        _require_printable(text_value)
        _require_length(text_value, 0, max_length)

    return SettingClass("text", kind, check=_check, optional=optional)


# ── url ───────────────────────────────────────────────────────────────────────


def _check_url(value: Any) -> None:
    text_value = str(value)
    _require_printable(text_value)
    _require_length(text_value, 1, 2048)
    scheme, sep, rest = text_value.partition("://")
    authority = rest.split("/", 1)[0].split("?", 1)[0]
    if not sep or scheme.lower() not in {"http", "https"} or not authority:
        raise ValueError("must be an http(s) URL with a host")
    if "@" in authority:
        raise ValueError("must not carry userinfo (user:password@)")
    if "#" in text_value:
        raise ValueError("must not carry a fragment (#)")


def url(optional: bool = False) -> SettingClass:
    """``url``: ``http``/``https`` with a host, no userinfo, no fragment."""
    return SettingClass("url", check=_check_url, optional=optional)


def _url_host(text_value: str) -> str:
    authority = text_value.partition("://")[2].split("/", 1)[0].split("?", 1)[0]
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


def is_plain_http_host(host_name: str) -> bool:
    """True when plain ``http`` is acceptable for *host_name* without an opt-in.

    A single-label name (a compose service), ``localhost``, a ``*.localhost``
    name or a loopback address (SV-Q5). Any other dotted host needs ``https``
    or the explicit ``ALLOW_INTERNAL_HTTP`` escape hatch. A non-ASCII name
    always needs one: an IDNA client maps ``。``, ``．`` and ``｡`` to ``.``, so
    such a name can be a dotted host that looks single-label here.
    """
    name = host_name.lower()
    if not name.isascii():
        return False
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return "." not in name


def url_needs_internal_http(value: Any) -> bool:
    """True when *value* is a plain-``http`` URL to a host that needs an opt-in."""
    text_value = str(value)
    if not text_value.lower().startswith("http://"):
        return False
    return not is_plain_http_host(_url_host(text_value))


# ── number / enum / bool / structured ─────────────────────────────────────────


def number(ge: int, le: int) -> SettingClass:
    """``number``: an integer from *ge* to *le* inclusive."""

    def _check(value: Any) -> None:
        if not ge <= int(value) <= le:
            raise ValueError(f"must be between {ge} and {le}")

    return SettingClass("number", check=_check)


def enum() -> SettingClass:
    """``enum``: a closed set; the field's ``Literal`` type enforces it."""
    return SettingClass("enum")


def flag() -> SettingClass:
    """``bool``: nothing beyond the type."""
    return SettingClass("bool")


def structured_list(
    check: Callable[[str], bool], description: str, *, max_items: int = 64
) -> SettingClass:
    """``structured``: a list of strings, each passing *check*."""

    def _check(items: Any) -> None:
        if len(items) > max_items:
            raise ValueError(f"must hold at most {max_items} entries")
        for item in items:
            _require_printable(str(item))
            if not check(str(item)):
                raise ValueError(f"every entry must be {description}")

    return SettingClass("structured", "list", check=_check)


def structured_text(
    check: Callable[[str], bool], description: str, *, max_length: int = 4096
) -> SettingClass:
    """``structured``: a comma-separated string, each entry passing *check*."""

    def _check(value: Any) -> None:
        text_value = str(value)
        _require_printable(text_value)
        _require_length(text_value, 1, max_length)
        if not all(check(item.strip()) for item in text_value.split(",")):
            raise ValueError(f"every comma-separated entry must be {description}")

    return SettingClass("structured", "comma-list", check=_check)


# ── classification lookup ─────────────────────────────────────────────────────


def _markers(annotation: Any) -> Iterator[SettingClass]:
    for meta in getattr(annotation, "__metadata__", ()):
        if isinstance(meta, SettingClass):
            yield meta
    for arg in get_args(annotation):
        yield from _markers(arg)


def setting_classes_of(info: FieldInfo) -> list[SettingClass]:
    """Return every validation-class marker of the field *info*.

    A correctly classified field has exactly one. The audit helper reports a
    field with none or with several.
    """
    found = [meta for meta in info.metadata if isinstance(meta, SettingClass)]
    found.extend(_markers(info.annotation))
    return found


def setting_class_of(info: FieldInfo) -> Optional[str]:
    """Return the class name of the field *info*, or None unless it has one."""
    markers = setting_classes_of(info)
    return markers[0].name if len(markers) == 1 else None


def fields_of_class(model: Any, *names: str) -> list[str]:
    """Return the fields of the model class *model* whose class is in *names*."""
    fields: dict[str, FieldInfo] = model.model_fields
    return [name for name, info in fields.items() if setting_class_of(info) in names]
