"""The settings placeholder rule (settings-validation plan, SV-D1).

A value that contains the template placeholder ``changethis``, matched
case-insensitively, refuses startup. The rule holds for every field and type,
nested values included, and for every source: keyword arguments, ``.env``,
the process environment, ``<FIELD>_FILE`` mounts, the secrets directory,
Vault and code defaults. No environment is exempt.

:func:`find_placeholders` walks a value and returns the *paths* that hold the
placeholder, for example ``PRIVATE_API_CONSUMERS.media-service.secret``. It
never returns or logs a value, so a refusal can be reported safely (SV-S6).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from enum import Enum
from pathlib import PurePath
from typing import Any, Final

from pydantic import BaseModel, SecretBytes, SecretStr

#: The placeholder every env template uses for a value the operator must set.
PLACEHOLDER: Final[str] = "changethis"

_PLACEHOLDER_BYTES: Final[bytes] = PLACEHOLDER.encode("ascii")
# A mapping key is shown in a path only when it looks like an identifier, so a
# path never carries an arbitrary (possibly secret or huge) key.
_SAFE_KEY: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# Deeper nesting than this is not a settings value; refuse rather than recurse.
_MAX_DEPTH: Final[int] = 32


class PlaceholderDepthError(ValueError):
    """A settings value nests deeper than the placeholder walk allows."""


def _contains(text: str) -> bool:
    return PLACEHOLDER in text.lower()


def _key_segment(key: object, index: int) -> str:
    if isinstance(key, str) and _SAFE_KEY.match(key) and not _contains(key):
        return f".{key}"
    return f"[key {index}]"


def _scalar_text(value: object) -> str | None:
    """Return the text of a scalar the rule inspects, or None to skip it."""
    if isinstance(value, (SecretStr, SecretBytes)):
        value = value.get_secret_value()
    if isinstance(value, bytes):
        return value.decode("latin-1")
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, (str, PurePath)):
        return str(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return None
    # URL types (pydantic Url / AnyUrl / HttpUrl) and any other scalar render
    # through str(); containers and models are handled by the caller.
    return str(value)


def _walk_mapping(
    value: Mapping[Any, Any], path: str, depth: int, found: list[str]
) -> None:
    for index, (key, item) in enumerate(value.items()):
        segment = _key_segment(key, index)
        if isinstance(key, str) and _contains(key):
            found.append(f"{path}{segment}")
        _walk(item, f"{path}{segment}", depth + 1, found)


def _walk_iterable(
    value: Iterable[Any], path: str, depth: int, found: list[str]
) -> None:
    for index, item in enumerate(value):
        _walk(item, f"{path}[{index}]", depth + 1, found)


def _walk(value: Any, path: str, depth: int, found: list[str]) -> None:
    if depth > _MAX_DEPTH:
        raise PlaceholderDepthError(
            f"{path} nests deeper than {_MAX_DEPTH} levels; settings values "
            "are never that deep."
        )
    if isinstance(value, BaseModel):
        fields = type(value).model_fields
        _walk_mapping(
            {name: getattr(value, name) for name in fields}, path, depth, found
        )
    elif isinstance(value, Mapping):
        _walk_mapping(value, path, depth, found)
    elif isinstance(value, (list, tuple, set, frozenset)):
        _walk_iterable(value, path, depth, found)
    else:
        text = _scalar_text(value)
        if text is not None and _contains(text):
            found.append(path)


def find_placeholders(value: Any, path: str) -> list[str]:
    """Return every path under *path* whose value contains the placeholder.

    Args:
        value: Any settings value: a scalar, ``SecretStr``, bytes, a path, a
            URL, a mapping, a sequence, a set or a pydantic model, nested to
            any depth up to 32 levels.
        path: The name to report for *value* itself, usually the field name.

    Returns:
        The matching paths, in walk order. Mapping keys appear as
        ``.key`` when they look like identifiers, otherwise as
        ``[key N]``; sequence items appear as ``[N]``. Values never appear.

    Raises:
        PlaceholderDepthError: *value* nests deeper than 32 levels.
    """
    found: list[str] = []
    _walk(value, path, 0, found)
    return found


def placeholder_error(paths: Iterable[str]) -> ValueError:
    """Return the refusal for placeholder *paths*, naming paths only."""
    listed = ", ".join(sorted(set(paths)))
    return ValueError(
        f"Placeholder value '{PLACEHOLDER}' in {listed}. Every value that "
        f"contains '{PLACEHOLDER}' refuses startup, in every environment: "
        "set a real value."
    )


def assert_no_placeholders(values: Mapping[str, Any]) -> None:
    """Raise when any entry of *values* contains the placeholder.

    Args:
        values: Field name (or raw input key) to value.

    Raises:
        ValueError: One or more values contain the placeholder. The message
            names every path and no value.
        PlaceholderDepthError: A value nests deeper than 32 levels.
    """
    found: list[str] = []
    for name, value in values.items():
        found.extend(find_placeholders(value, str(name)))
    if found:
        raise placeholder_error(found)
