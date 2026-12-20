"""The unknown-key check over the process environment (settings-validation SV-Q4).

pydantic-settings refuses an undeclared key in a dotenv file or in the init
arguments (``extra="forbid"``), but it ignores one in the process
environment. Compose passes a service's ``env_file`` to the container that
way, so a mistyped key there would be dropped silently and its setting would
fall back to the default.

:func:`find_unknown_env_keys` closes that gap. It refuses an undeclared key
that shares the first ``_`` token of a declared setting (the setting's
namespace), or that is within two edits of a declared setting, its
``<FIELD>_FILE`` form or an allowed key. A refusal names the key and the
nearest setting, never the value.

Accepted residual: a typo that changes the first token by more than two
edits, and a key outside every namespace (``FOO=1``), which is not a typo of
a setting.

The module needs only the standard library, so a settings class outside the
SDK (the media worker, SV8) can keep a byte-identical copy.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

#: Start of every refusal message, so a caller can tell this check's refusal
#: from any other.
UNKNOWN_ENV_KEY_ERROR: Final[str] = "Unknown environment key"

#: Suffix of the Docker/Kubernetes ``<FIELD>_FILE`` secret indirection.
FILE_SUFFIX: Final[str] = "_FILE"

#: Edits within which an undeclared key counts as a typo of a setting.
MAX_EDITS: Final[int] = 2

#: Keys an operating system or desktop session sets that fall in a settings
#: namespace: ``SESSION_MANAGER`` (X11 and GNOME sessions) and ``EMAIL``
#: (read by git and mail tools). They are never settings, so they are always
#: allowed.
HOST_ENV_KEYS: Final[frozenset[str]] = frozenset({"EMAIL", "SESSION_MANAGER"})

_SAFE_KEY: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_.-]{1,128}")


@dataclass(frozen=True)
class UnknownEnvKey:
    """One refused key. ``reason`` is ``namespace``, ``near`` or ``file``."""

    key: str
    nearest: str
    reason: str

    def __str__(self) -> str:
        key = self.key if _SAFE_KEY.fullmatch(self.key) else "[unprintable key]"
        if self.reason == "file":
            return (
                f"{key} (this settings class reads no _FILE keys; set {self.nearest})"
            )
        return f"{key} (nearest setting: {self.nearest})"


def edit_distance(left: str, right: str, limit: int = MAX_EDITS) -> int:
    """Return the Levenshtein distance of *left* and *right*, capped at ``limit + 1``."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for row, char in enumerate(left, 1):
        current = [row]
        for col, other in enumerate(right, 1):
            current.append(
                min(
                    previous[col] + 1,
                    current[col - 1] + 1,
                    previous[col - 1] + (char != other),
                )
            )
        if min(current) > limit:
            return limit + 1
        previous = current
    return min(previous[-1], limit + 1)


def _with_file_suffix(names: Iterable[str]) -> set[str]:
    return {name + FILE_SUFFIX for name in names}


def _namespaces(upper: set[str], targets: Iterable[str]) -> dict[str, list[str]]:
    """Map each declared first token to the targets that share it.

    A namespace is the first token of a declared field. Its pool for the
    nearest name also holds the ``_FILE`` forms and allowed keys with it.
    """
    namespaces: dict[str, list[str]] = {name.split("_", 1)[0]: [] for name in upper}
    for target in targets:
        namespaces.get(target.split("_", 1)[0], []).append(target)
    return namespaces


class EnvKeyPolicy:
    """The process-environment keys one settings class accepts.

    Build it once per class: it remembers the verdict for every key it has
    seen, so a check on each instantiation costs only the new keys. The
    arguments are those of :func:`find_unknown_env_keys`.
    """

    def __init__(
        self,
        declared: Iterable[str],
        *,
        file_source: bool,
        allowed: Iterable[str],
        reserved_prefixes: Iterable[str],
        case_sensitive: bool,
    ) -> None:
        names = set(declared)
        allowed = tuple(allowed)
        upper = {name.upper() for name in names}
        self._seen: dict[str, UnknownEnvKey | None] = {}
        self.case_sensitive = case_sensitive
        self.file_source = file_source
        self.exact = names if case_sensitive else upper
        # The _FILE source reads ``getenv(f"{field}_FILE")``: an exact name.
        self.files = _with_file_suffix(names) if file_source else set()
        self.allowed = set(allowed) | HOST_ENV_KEYS
        self.prefixes = tuple(prefix.upper() for prefix in reserved_prefixes)
        self.targets = sorted(
            upper | _with_file_suffix(upper) | {key.upper() for key in allowed}
        )
        self.namespaces = _namespaces(upper, self.targets)
        self.file_owner = {name.upper() + FILE_SUFFIX: name for name in names}

    def is_allowed(self, key: str) -> bool:
        """True for a declared key, an allowed key or a reserved-prefix key."""
        if (key if self.case_sensitive else key.upper()) in self.exact:
            return True
        if key in self.files or key in self.allowed:
            return True
        return bool(self.prefixes) and key.upper().startswith(self.prefixes)

    def find(self, env_keys: Iterable[str]) -> list[UnknownEnvKey]:
        """Return the refused keys of *env_keys*, sorted by key."""
        found = (self.refusal(key) for key in sorted(env_keys))
        return [item for item in found if item is not None]

    def refusal(self, key: str) -> UnknownEnvKey | None:
        """Return why *key* is refused, or ``None`` when it is allowed."""
        if key not in self._seen:
            self._seen[key] = self._judge(key)
        return self._seen[key]

    def _judge(self, key: str) -> UnknownEnvKey | None:
        if self.is_allowed(key):
            return None
        upper = key.upper()
        if upper in self.file_owner:
            owner = self.file_owner[upper]
            if self.file_source:  # read only under its exact name
                return UnknownEnvKey(key, owner + FILE_SUFFIX, "near")
            return UnknownEnvKey(key, owner, "file")
        namespace = self.namespaces.get(upper.split("_", 1)[0])
        if namespace:
            return UnknownEnvKey(key, self.nearest(upper, namespace), "namespace")
        if any(edit_distance(upper, target) <= MAX_EDITS for target in self.targets):
            return UnknownEnvKey(key, self.nearest(upper), "near")
        return None

    def nearest(self, upper: str, pool: Iterable[str] | None = None) -> str:
        """Return the name of *pool* closest to the upper-case *upper*.

        The pool defaults to every declared name, its ``_FILE`` form and the
        allowed keys; a namespace refusal passes the namespace's fields.
        """
        return min(
            self.targets if pool is None else pool,
            key=lambda target: (
                edit_distance(upper, target, max(len(upper), len(target))),
                target,
            ),
        )


def find_unknown_env_keys(
    env_keys: Iterable[str],
    declared: Iterable[str],
    *,
    file_source: bool,
    allowed: Iterable[str] = (),
    reserved_prefixes: Iterable[str] = (),
    case_sensitive: bool = False,
) -> list[UnknownEnvKey]:
    """Return the process-environment keys a settings class must refuse.

    Args:
        env_keys: The keys of the process environment.
        declared: The environment names of the class's fields.
        file_source: The class reads ``<FIELD>_FILE`` keys. Without it such a
            key is refused, since it would be ignored.
        allowed: Undeclared keys the class reads itself (exact names), such
            as the SDK's Vault keys. A typo of one is refused.
        reserved_prefixes: Prefixes of test or tooling keys the class's own
            tests set (``MEDIA_TEST_``). No field may start with one.
        case_sensitive: The class matches field names case-sensitively.

    Returns:
        The refused keys, sorted by key.
    """
    return EnvKeyPolicy(
        declared,
        file_source=file_source,
        allowed=allowed,
        reserved_prefixes=reserved_prefixes,
        case_sensitive=case_sensitive,
    ).find(env_keys)


def unknown_env_keys_message(found: Iterable[UnknownEnvKey]) -> str:
    """Return the refusal for *found*: keys and nearest settings, never values."""
    listed = "; ".join(str(item) for item in found)
    return (
        f"{UNKNOWN_ENV_KEY_ERROR} in the process environment: {listed}. A key in "
        "a setting's namespace, or within two edits of a setting, is a mistyped "
        "or unsupported setting and would be ignored: fix its name or remove it."
    )


__all__ = [
    "FILE_SUFFIX",
    "EnvKeyPolicy",
    "HOST_ENV_KEYS",
    "MAX_EDITS",
    "UNKNOWN_ENV_KEY_ERROR",
    "UnknownEnvKey",
    "edit_distance",
    "find_unknown_env_keys",
    "unknown_env_keys_message",
]
