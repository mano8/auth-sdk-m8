"""Utility helpers."""

from auth_sdk_m8.utils.email import normalize_email
from auth_sdk_m8.utils.profile import (
    MAX_AVATAR_URL_LENGTH,
    MAX_FULL_NAME_LENGTH,
    ProfileFields,
    normalize_avatar_url,
    normalize_profile_fields,
    normalize_profile_name,
    normalize_token_avatar,
    normalize_token_name,
)

__all__ = [
    "MAX_AVATAR_URL_LENGTH",
    "MAX_FULL_NAME_LENGTH",
    "ProfileFields",
    "normalize_avatar_url",
    "normalize_email",
    "normalize_profile_fields",
    "normalize_profile_name",
    "normalize_token_avatar",
    "normalize_token_name",
]
