"""Red-team R9a — strict auth degradation.

Covers:
- the AUTH_STRICT_MODE default follows the production gate
  (ENVIRONMENT == "production" or STRICT_PRODUCTION_MODE) unless set;
- _check_degradation_config(): every rule branch;
- check_config_health() integration: an effective fail_open is fatal under
  STRICT_PRODUCTION_MODE and a warning in production.
"""

from typing import Any, cast

import pytest
from pydantic import model_validator
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.core.config_health import (
    _check_degradation_config,
    _SettingsProto,
    check_config_health,
)
from auth_sdk_m8.core.exceptions import ConfigurationError
from tests.conftest import PROD_VALID_KEY, VALID_SETTINGS_KWARGS, IsolatedSettings

_CONTROLS = ("refresh_validation", "session_write", "rate_limit", "access_revocation")
# Production-safe keys, so the placeholder guard accepts production settings.
_KWARGS: dict[str, Any] = {
    **VALID_SETTINGS_KWARGS,
    "SECRET_KEY": PROD_VALID_KEY,
    "ACCESS_SECRET_KEY": PROD_VALID_KEY,
    "REFRESH_SECRET_KEY": PROD_VALID_KEY,
    "EVENT_SIGNING_KEY": PROD_VALID_KEY,
}


def _settings(**overrides: Any) -> IsolatedSettings:
    return IsolatedSettings(**{**_KWARGS, **overrides})


# ── AUTH_STRICT_MODE default ──────────────────────────────────────────────────


@pytest.mark.parametrize("environment", ["local", "development", "staging"])
def test_auth_strict_mode_defaults_false_outside_production(environment: str) -> None:
    """Unset, non-production, not strict → AUTH_STRICT_MODE stays False."""
    s = _settings(ENVIRONMENT=environment)
    assert s.AUTH_STRICT_MODE is False
    assert s.effective_failure_mode("rate_limit") == "fail_open"


def test_auth_strict_mode_defaults_true_in_production() -> None:
    """Unset + ENVIRONMENT=production → AUTH_STRICT_MODE is True."""
    s = _settings(ENVIRONMENT="production")
    assert s.AUTH_STRICT_MODE is True
    for control in _CONTROLS:
        assert s.effective_failure_mode(control) == "fail_closed"  # type: ignore[arg-type]


def test_auth_strict_mode_defaults_true_under_strict_production_mode() -> None:
    """Unset + STRICT_PRODUCTION_MODE → AUTH_STRICT_MODE is True, even locally."""
    s = _settings(ENVIRONMENT="local", STRICT_PRODUCTION_MODE=True)
    assert s.AUTH_STRICT_MODE is True


def test_strict_production_default_closes_an_explicit_rate_limit_fail_open() -> None:
    """The durable fix: strict + RATE_LIMIT fail_open is effectively closed."""
    s = _settings(STRICT_PRODUCTION_MODE=True, RATE_LIMIT_FAILURE_MODE="fail_open")
    assert s.effective_failure_mode("rate_limit") == "fail_closed"


def test_explicit_auth_strict_mode_false_wins_in_production() -> None:
    """An explicit AUTH_STRICT_MODE=false opts out of the production default."""
    s = _settings(ENVIRONMENT="production", AUTH_STRICT_MODE=False)
    assert s.AUTH_STRICT_MODE is False
    assert s.effective_failure_mode("rate_limit") == "fail_open"


def test_explicit_auth_strict_mode_true_wins_locally() -> None:
    """An explicit AUTH_STRICT_MODE=true holds outside production."""
    s = _settings(ENVIRONMENT="local", AUTH_STRICT_MODE=True)
    assert s.AUTH_STRICT_MODE is True


def test_derived_auth_strict_mode_stays_unset() -> None:
    """The derived value is not recorded as explicitly set."""
    assert (
        "AUTH_STRICT_MODE" not in _settings(ENVIRONMENT="production").model_fields_set
    )
    assert "AUTH_STRICT_MODE" in _settings(AUTH_STRICT_MODE=False).model_fields_set


class _EnvSettings(CommonSettings):
    """CommonSettings reading kwargs and the process environment, no dotenv."""

    model_config = SettingsConfigDict(env_file=None)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: Any,
        init_settings: Any,
        env_settings: Any,
        dotenv_settings: Any,
        file_secret_settings: Any,
    ) -> tuple[Any, ...]:
        return (init_settings, env_settings)


def test_auth_strict_mode_from_environment_counts_as_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AUTH_STRICT_MODE=false in the environment opts out like a keyword does."""
    monkeypatch.setenv("AUTH_STRICT_MODE", "false")
    s = _EnvSettings(**{**_KWARGS, "ENVIRONMENT": "production"})
    assert s.AUTH_STRICT_MODE is False


class _ReadsStrictMode(IsolatedSettings):
    """A consumer subclass whose own validator reads AUTH_STRICT_MODE."""

    @model_validator(mode="after")
    def _record_strict_mode(self) -> "_ReadsStrictMode":
        object.__setattr__(self, "_seen", self.AUTH_STRICT_MODE)
        return self


def test_subclass_validators_read_the_derived_value() -> None:
    """The derivation runs before every subclass validator."""
    s = _ReadsStrictMode(**{**_KWARGS, "ENVIRONMENT": "production"})
    assert s.__dict__["_seen"] is True


# ── _check_degradation_config unit tests ──────────────────────────────────────


class _D:
    """Minimal settings stub with a per-control effective failure mode."""

    ACCESS_TOKEN_ALGORITHM = "HS256"
    TOKEN_MODE = "stateless"

    def __init__(self, *open_controls: str) -> None:
        self._open = set(open_controls)

    def effective_failure_mode(self, control: str) -> str:
        return "fail_open" if control in self._open else "fail_closed"

    @property
    def is_stateless(self) -> bool:
        return True

    @property
    def requires_redis(self) -> bool:
        return False


def test_degradation_no_effective_mode_is_noop() -> None:
    """Settings without effective_failure_mode → no-op (backward-compatible)."""

    class _NoAttr:
        pass

    fatal, warnings = _check_degradation_config(
        cast("_SettingsProto", _NoAttr()), "production", True
    )
    assert (fatal, warnings) == ([], [])


@pytest.mark.parametrize("environment", ["local", "development", "staging"])
def test_degradation_fail_open_outside_production_is_noop(environment: str) -> None:
    """Non-production, not strict → no finding, even with fail_open."""
    s = cast("_SettingsProto", _D("rate_limit"))
    assert _check_degradation_config(s, environment, False) == ([], [])


def test_degradation_all_closed_is_clean() -> None:
    """Every control fail_closed → clean in production and under strict."""
    s = cast("_SettingsProto", _D())
    assert _check_degradation_config(s, "production", False) == ([], [])
    assert _check_degradation_config(s, "production", True) == ([], [])


def test_degradation_rate_limit_open_warns_in_production() -> None:
    """Production + fail_open rate limit → a warning naming the setting."""
    fatal, warnings = _check_degradation_config(
        cast("_SettingsProto", _D("rate_limit")), "production", False
    )
    assert fatal == []
    assert len(warnings) == 1
    assert "RATE_LIMIT_FAILURE_MODE" in warnings[0]
    assert "AUTH_STRICT_MODE" in warnings[0]


def test_degradation_fail_open_is_fatal_under_strict() -> None:
    """Strict + fail_open → fatal, in any environment."""
    fatal, warnings = _check_degradation_config(
        cast("_SettingsProto", _D("rate_limit")), "local", True
    )
    assert warnings == []
    assert len(fatal) == 1
    assert "RATE_LIMIT_FAILURE_MODE" in fatal[0]


def test_degradation_names_every_open_control_rate_limit_first() -> None:
    """Every open control's setting is named, RATE_LIMIT_FAILURE_MODE first."""
    _, warnings = _check_degradation_config(
        cast("_SettingsProto", _D("session_write", "rate_limit")), "production", False
    )
    msg = warnings[0]
    assert "RATE_LIMIT_FAILURE_MODE, SESSION_WRITE_FAILURE_MODE" in msg
    assert "REFRESH_VALIDATION_FAILURE_MODE" not in msg
    assert "ACCESS_REVOCATION_FAILURE_MODE" not in msg


# ── check_config_health integration ───────────────────────────────────────────


class _Logger:
    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.criticals: list[str] = []

    def warning(self, msg: str, *args: object) -> None:
        self.warnings.append(msg)

    def critical(self, msg: str, *args: object) -> None:
        self.criticals.append(msg)


def _degradation_lines(lines: list[str]) -> list[str]:
    return [line for line in lines if "RATE_LIMIT_FAILURE_MODE" in line]


def test_strict_with_explicit_fail_open_raises_at_startup() -> None:
    """R9a acceptance: STRICT_PRODUCTION_MODE + an effective fail_open is fatal."""
    s = _settings(
        STRICT_PRODUCTION_MODE=True,
        AUTH_STRICT_MODE=False,
        RATE_LIMIT_FAILURE_MODE="fail_open",
    )
    logger = _Logger()
    with pytest.raises(ConfigurationError):
        check_config_health(s, logger)
    assert len(_degradation_lines(logger.criticals)) == 1
    assert _degradation_lines(logger.warnings) == []


def test_production_with_explicit_fail_open_warns() -> None:
    """Production, not strict, AUTH_STRICT_MODE=false → a startup warning."""
    s = _settings(ENVIRONMENT="production", AUTH_STRICT_MODE=False)
    logger = _Logger()
    try:
        check_config_health(s, logger)
    except ConfigurationError:
        pass  # other production checks may be fatal for the test kwargs
    assert len(_degradation_lines(logger.warnings)) == 1
    assert _degradation_lines(logger.criticals) == []


def test_production_default_has_no_degradation_finding() -> None:
    """Production with AUTH_STRICT_MODE unset → closed, so nothing to report."""
    s = _settings(ENVIRONMENT="production")
    logger = _Logger()
    try:
        check_config_health(s, logger)
    except ConfigurationError:
        pass  # other production checks may be fatal for the test kwargs
    assert _degradation_lines(logger.warnings + logger.criticals) == []
