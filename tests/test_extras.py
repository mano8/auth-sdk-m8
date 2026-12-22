"""The ``all`` extra installs exactly what the runtime extras install.

``all`` is documented as "every optional feature", but it is a hand-kept
list: an extra that gains a dependency can leave ``all`` behind, as the
``issuer`` extra did with ``anyio``. ``dev`` is tooling, not a feature, so
it is the one extra ``all`` does not cover.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
NOT_FEATURES = {"all", "dev"}


def _extras() -> dict[str, list[str]]:
    with PYPROJECT.open("rb") as handle:
        project = tomllib.load(handle)["project"]
    extras: dict[str, list[str]] = project["optional-dependencies"]
    return extras


def test_all_extra_is_the_union_of_the_runtime_extras() -> None:
    extras = _extras()
    features = {
        requirement
        for name, requirements in extras.items()
        if name not in NOT_FEATURES
        for requirement in requirements
    }
    declared = set(extras["all"])
    assert not features - declared, f"missing from all: {sorted(features - declared)}"
    assert not declared - features, f"only in all: {sorted(declared - features)}"


def test_all_extra_lists_each_requirement_once() -> None:
    requirements = _extras()["all"]
    assert len(requirements) == len(set(requirements))
