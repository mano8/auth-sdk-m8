"""Standard service metadata schema shared across every m8 service.

Pure Pydantic — no FastAPI import — so non-web SDK users can build/validate a
``ServiceMeta`` without pulling the ``fastapi`` extra. The mountable router that
serves it lives in :mod:`auth_sdk_m8.controllers.meta`.
"""

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


def _is_none(value: object) -> bool:
    return value is None


class ServiceContract(BaseModel):
    """Identity of the contract a service implements.

    A consumer that checks its token issuer at startup also publishes the
    issuer versions it requires: ``issuer_minimum_supported`` (a PEP 440
    specifier set) and ``issuer_recommended_minimum`` (one version), the
    effective values after any operator override. Both are optional and
    omitted from the serialized document when unset, so a service that does
    not declare them (the issuer itself, or an older consumer) serves the same
    ``/meta`` as before. A reader must treat their absence as *unknown*, never
    as *compatible*. They are bounded strings, not parsed here: this module
    stays pydantic-only.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "name": "example-service",
                    "version": "1.4.0",
                    "range": "^1.0.0",
                    "issuer_minimum_supported": ">=1.2.0,<2.0.0",
                    "issuer_recommended_minimum": "1.3.0",
                }
            ]
        }
    )

    name: str = Field(min_length=1, description="Contract name.")
    version: str = Field(min_length=1, description="Contract version.")
    range: str = Field(min_length=1, description="Compatible semver range.")
    issuer_minimum_supported: Optional[str] = Field(
        default=None,
        min_length=1,
        max_length=128,
        exclude_if=_is_none,
        description=(
            "PEP 440 specifier set the token issuer's version must satisfy, "
            "e.g. '>=1.2.0,<2.0.0'. Absent: the service declares none."
        ),
    )
    issuer_recommended_minimum: Optional[str] = Field(
        default=None,
        min_length=1,
        max_length=64,
        exclude_if=_is_none,
        description=(
            "Issuer version below which a supported issuer is flagged. "
            "Absent: the service declares none."
        ),
    )


class ServiceMeta(BaseModel):
    """Public, minimal service identity for client compatibility checks.

    Exposed at ``{API_PREFIX}/meta`` so clients can assert compatibility before
    authenticating. Carries only service/version/contract — never build paths,
    hostnames, dependency internals, or secrets.
    """

    service: str = Field(min_length=1, description="Service name.")
    version: str = Field(min_length=1, description="Service package version.")
    api_version: str = Field(min_length=1, description="API version, e.g. 'v1'.")
    contract: ServiceContract = Field(description="Contract identity.")
