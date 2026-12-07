"""User and session Pydantic schemas."""

import uuid
from datetime import datetime
from typing import Optional, Self

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

from auth_sdk_m8.authorization import validate_privilege_claims
from auth_sdk_m8.schemas.base import ProviderId, RoleType
from auth_sdk_m8.utils.email import normalize_email
from auth_sdk_m8.utils.profile import normalize_token_avatar, normalize_token_name


class UserModel(BaseModel):
    """Pydantic representation of an authenticated user.

    ``role`` and ``is_superuser`` must agree per the canonical truth table
    (see :mod:`auth_sdk_m8.authorization`), so an inconsistent pair can never
    reach an authorization decision through this model.
    """

    id: uuid.UUID
    email: EmailStr

    @field_validator("email", mode="before")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        """Normalise email to lowercase and strip whitespace."""
        return normalize_email(v)

    full_name: Optional[str] = None
    avatar: Optional[str] = None
    is_active: bool = True
    email_verified: bool = False
    is_superuser: bool = False
    role: RoleType = RoleType.USER
    tenant_id: Optional[uuid.UUID] = None  # coerced from the token's string claim

    @field_validator("full_name", mode="before")
    @classmethod
    def normalise_full_name(cls, v: object) -> Optional[str]:
        """Normalize the display name; never reject (see ``normalize_token_name``)."""
        return normalize_token_name(v)

    @field_validator("avatar", mode="before")
    @classmethod
    def normalise_avatar(cls, v: object) -> Optional[str]:
        """Normalize the avatar URL; never reject (see ``normalize_token_avatar``)."""
        return normalize_token_avatar(v)

    @model_validator(mode="after")
    def validate_privilege_claim_consistency(self) -> Self:
        """Reject a ``role``/``is_superuser`` pair outside the truth table.

        Raises:
            InconsistentPrivilegeClaimsError: Wrapped by Pydantic into a
                ``ValidationError`` carrying only the bounded reason code.
        """
        validate_privilege_claims(self.role, self.is_superuser)
        return self


class SessionModel(BaseModel):
    """Pydantic representation of a client session."""

    id: uuid.UUID
    #: Any well-formed provider id (an open set); compare against
    #: :class:`~auth_sdk_m8.schemas.base.AuthProviderType` for the built-in ones.
    provider: ProviderId
    jwt_jti: str = Field(min_length=16, max_length=128, description="JWT ID")
    refresh_token_hash: str = Field(
        min_length=64, max_length=128, description="Hash of refresh token"
    )
    jwt_expires_at: datetime = Field(description="JWT expiration (UTC)")
    refresh_expires_at: datetime = Field(description="Refresh token expiration (UTC)")
    external_access_token: Optional[str] = Field(
        default=None, max_length=2048, description="The provider's OAuth access token"
    )
    external_refresh_token: Optional[str] = Field(
        default=None, max_length=2048, description="The provider's OAuth refresh token"
    )
    external_token_expires_at: Optional[datetime] = Field(
        default=None, description="The provider's OAuth token expiration (UTC)"
    )
