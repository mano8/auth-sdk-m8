"""Settings validation errors never repeat configuration values.

Pydantic's default error text appends ``input_value=``: for a model-level
check that is the whole input dict, holding every secret read from kwargs, env,
``.env``, ``*_FILE`` or Vault; for a field error, the rejected value itself.
``CommonSettings`` sets ``hide_input_in_errors=True``, and a service subclass
that declares its own ``model_config`` keeps it.
"""

import pytest
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict

from auth_sdk_m8.core.config import CommonSettings
from tests.conftest import (
    VALID_KEY,
    VALID_PASSWORD,
    VALID_SETTINGS_KWARGS,
    IsolatedSettings,
)


def _error_text(**overrides: object) -> str:
    with pytest.raises(ValidationError) as excinfo:
        IsolatedSettings(**{**VALID_SETTINGS_KWARGS, **overrides})
    return str(excinfo.value)


def test_common_settings_hides_input_in_errors() -> None:
    assert CommonSettings.model_config.get("hide_input_in_errors") is True


def test_subclass_with_its_own_model_config_keeps_it() -> None:
    """Services declare ``model_config``; pydantic merges it with the base."""

    class ServiceSettings(CommonSettings):
        model_config = SettingsConfigDict(env_file=None, extra="ignore")

    assert IsolatedSettings.model_config.get("hide_input_in_errors") is True
    assert ServiceSettings.model_config.get("hide_input_in_errors") is True


def test_model_level_error_does_not_echo_secrets() -> None:
    message = _error_text(REFRESH_TOKEN_ALGORITHM="RS256")
    assert "REFRESH_TOKEN_ALGORITHM must be HS256" in message
    assert "input_value" not in message
    assert VALID_KEY not in message
    assert VALID_PASSWORD not in message


def test_field_error_does_not_echo_the_rejected_value() -> None:
    message = _error_text(DB_PORT="Secret!LikeValue1")
    assert "DB_PORT" in message
    assert "Secret!LikeValue1" not in message
