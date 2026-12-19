"""Issuer compatibility: a generic verdict and an explicit ``/meta`` client.

The consumer framework declares which issuer it expects and the version
floors it needs, fetches the issuer's ``/meta`` with
:func:`fetch_issuer_meta`, and judges the result with
:func:`evaluate_issuer_compatibility`. Nothing here holds a service name or a
version of its own, and nothing performs I/O on import or construction.

Requires the ``issuer`` extra:  ``pip install "auth-sdk-m8[issuer]"``.
"""

from auth_sdk_m8.issuer.compatibility import (
    CODE_STATUS,
    ISSUER_IDENTITY_MISMATCH,
    ISSUER_META_INVALID,
    ISSUER_META_VERSION_MISSING,
    ISSUER_UNREACHABLE,
    ISSUER_VERSION_UNSUPPORTED,
    IssuerCode,
    IssuerCompatibility,
    IssuerFetchCode,
    IssuerFetchError,
    IssuerMetaObservation,
    IssuerStatus,
    display_untrusted,
    evaluate_issuer_compatibility,
)
from auth_sdk_m8.issuer.meta_client import (
    IssuerMetaResult,
    derive_issuer_meta_url,
    fetch_issuer_meta,
    parse_issuer_meta,
)

__all__ = [
    "CODE_STATUS",
    "ISSUER_IDENTITY_MISMATCH",
    "ISSUER_META_INVALID",
    "ISSUER_META_VERSION_MISSING",
    "ISSUER_UNREACHABLE",
    "ISSUER_VERSION_UNSUPPORTED",
    "IssuerCode",
    "IssuerCompatibility",
    "IssuerFetchCode",
    "IssuerFetchError",
    "IssuerMetaObservation",
    "IssuerMetaResult",
    "IssuerStatus",
    "derive_issuer_meta_url",
    "display_untrusted",
    "evaluate_issuer_compatibility",
    "fetch_issuer_meta",
    "parse_issuer_meta",
]
