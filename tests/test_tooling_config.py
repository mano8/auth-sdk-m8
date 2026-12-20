"""Tooling configuration stays consistent with the supported Python range."""

import re
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def test_ruff_target_version_is_the_oldest_supported_python() -> None:
    """``ruff format`` must not emit syntax newer than ``requires-python``.

    A newer target lets the formatter rewrite ``except (A, B):`` to the
    unparenthesised form that only Python 3.14 parses.
    """
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    match = re.fullmatch(r">=\s*3\.(\d+)", config["project"]["requires-python"])
    assert match, "requires-python must be a plain '>=3.N' floor"
    assert config["tool"]["ruff"]["target-version"] == f"py3{match.group(1)}"
