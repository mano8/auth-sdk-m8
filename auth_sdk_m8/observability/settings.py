"""Pydantic-settings mixin that adds METRICS_ENABLED and METRICS_GROUPS fields."""

from typing import Annotated

from pydantic import BaseModel

from auth_sdk_m8.core.setting_classes import flag, structured_text

_METRICS_GROUP_NAMES = frozenset(
    {"all", "traffic", "performance", "reliability", "health", "auth"}
)


def _is_metrics_group(item: str) -> bool:
    return item.lower() in _METRICS_GROUP_NAMES


class ObservabilitySettingsMixin(BaseModel):
    """Add to any pydantic-settings Settings class to enable metrics config.

    Example::

        class Settings(ObservabilitySettingsMixin, CommonSettings):
            ...

    Environment variables:

    * ``METRICS_ENABLED`` — master switch (default: ``false``)
    * ``METRICS_GROUPS``  — comma-separated groups (default: ``"all"``)

    Valid group names: ``all``, ``traffic``, ``performance``,
    ``reliability``, ``health``, ``auth``.
    """

    # Observability — Prometheus metrics (disabled by default for zero overhead)
    METRICS_ENABLED: Annotated[bool, flag()] = False
    # Comma-separated groups to enable. Valid values:
    #   all, traffic, performance, reliability, health, auth
    # Examples: "all"  |  "traffic,performance"  |  "auth,health"
    METRICS_GROUPS: Annotated[
        str,
        structured_text(
            _is_metrics_group,
            "a metrics group: all, traffic, performance, reliability, health or auth",
        ),
    ] = "all"
