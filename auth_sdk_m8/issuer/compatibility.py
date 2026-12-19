"""Generic issuer compatibility verdict over an observed ``/meta`` document.

Pure functions over data the caller hands in: no network I/O, no settings
read, and no service identity or version data of its own. The caller (the
consumer framework) declares which issuer it expects and the floors it needs;
this module only judges an observation against them.

Order of checks: a fetch error first, then identity (``service`` and
``contract.name`` must both equal the expected service), then the version.
Identity is checked before the version, so a sibling service at a passing
version is still rejected.

Versions and floors are PEP 440 (``packaging``). ``minimum_supported`` is a
specifier set in comma syntax (for example ``">=1.2.0,<2.0.0"``);
``recommended_minimum`` is one version. Pre-release and local-label issuer
versions are evaluated as ordinary versions: a pre-release of the floor
itself (``1.2.0rc1``) is still below a ``>=1.2.0`` floor, as PEP 440 orders
it. The issuer's own ``contract.range`` is never read.

Strings read from the issuer are length-capped and ``repr``-escaped before
they reach a ``reason`` or ``observed_version``, so a hostile ``/meta``
cannot inject log lines.

Requires the ``issuer`` extra:  ``pip install "auth-sdk-m8[issuer]"``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal, Optional

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

#: Verdict status, the vocabulary the browser compatibility helpers use.
IssuerStatus = Literal["compatible", "incompatible", "unknown"]

#: Structured verdict codes. Tests and logs match on these, never on text.
IssuerCode = Literal[
    "issuer-unreachable",
    "issuer-meta-invalid",
    "issuer-meta-version-missing",
    "issuer-identity-mismatch",
    "issuer-version-unsupported",
]

#: Codes a fetch can produce before any verdict (see ``IssuerFetchError``).
IssuerFetchCode = Literal["issuer-unreachable", "issuer-meta-invalid"]

ISSUER_UNREACHABLE: Final = "issuer-unreachable"
ISSUER_META_INVALID: Final = "issuer-meta-invalid"
ISSUER_META_VERSION_MISSING: Final = "issuer-meta-version-missing"
ISSUER_IDENTITY_MISMATCH: Final = "issuer-identity-mismatch"
ISSUER_VERSION_UNSUPPORTED: Final = "issuer-version-unsupported"

#: Status each code maps to: the issuer could not be judged (``unknown``), or
#: it was judged and refused (``incompatible``).
CODE_STATUS: Final[dict[IssuerCode, IssuerStatus]] = {
    "issuer-unreachable": "unknown",
    "issuer-meta-invalid": "unknown",
    "issuer-meta-version-missing": "unknown",
    "issuer-identity-mismatch": "incompatible",
    "issuer-version-unsupported": "incompatible",
}

#: Longest slice of an issuer-supplied string shown in a reason.
MAX_DISPLAY_CHARS: Final = 64
#: Longest caller-supplied reason kept on a fetch error.
MAX_REASON_CHARS: Final = 256


def display_untrusted(value: str, limit: int = MAX_DISPLAY_CHARS) -> str:
    """Return *value* length-capped and ``repr``-escaped for logs and errors.

    Newlines, control characters and quotes are escaped by ``repr``; a value
    longer than *limit* is cut and the number of dropped characters noted.

    Args:
        value: A string read from the issuer.
        limit: Characters kept before the cut.

    Returns:
        A single-line, bounded representation safe to log.
    """
    shown = repr(value[:limit])
    dropped = len(value) - limit
    return f"{shown}…(+{dropped} chars)" if dropped > 0 else shown


@dataclass(frozen=True)
class IssuerMetaObservation:
    """The identity fields of an issuer ``/meta`` document, as received.

    Attributes:
        service: Top-level ``service``.
        contract_name: ``contract.name``.
        version: Top-level ``version``; ``None`` when absent, empty or not a
            string.
    """

    service: str
    contract_name: str
    version: Optional[str]


@dataclass(frozen=True)
class IssuerFetchError:
    """Why no ``IssuerMetaObservation`` could be produced.

    Attributes:
        code: ``issuer-unreachable`` (transport error, timeout, 502/503/504)
            or ``issuer-meta-invalid`` (any other answer that is not a valid
            ``/meta`` document).
        retryable: Whether a later attempt may succeed. True exactly for
            ``issuer-unreachable``; the retry policy is the caller's.
        reason: Short, bounded description. Never contains issuer-supplied
            text unescaped.
    """

    code: IssuerFetchCode
    retryable: bool
    reason: str

    def __post_init__(self) -> None:
        if self.retryable != (self.code == ISSUER_UNREACHABLE):
            raise ValueError("retryable must be True exactly for issuer-unreachable")
        if len(self.reason) > MAX_REASON_CHARS:
            object.__setattr__(self, "reason", self.reason[:MAX_REASON_CHARS])


@dataclass(frozen=True)
class IssuerCompatibility:
    """The verdict on one issuer observation.

    Attributes:
        status: ``compatible``, ``incompatible`` or ``unknown``.
        code: ``None`` when compatible, else the reason code.
        reason: Short, bounded, escaped explanation.
        observed_version: The issuer's version, capped and escaped, or
            ``None`` when it was not read.
        expected: The ``minimum_supported`` specifier judged against.
        below_recommended: True when compatible but older than
            ``recommended_minimum``; the caller decides how loud to be.
    """

    status: IssuerStatus
    code: Optional[IssuerCode]
    reason: str
    observed_version: Optional[str]
    expected: str
    below_recommended: bool = False

    @property
    def compatible(self) -> bool:
        """Whether the issuer satisfies the declared requirement."""
        return self.status == "compatible"


def _parse_requirement(
    expected_service: str,
    minimum_supported: str,
    recommended_minimum: Optional[str],
) -> tuple[SpecifierSet, Optional[Version]]:
    """Validate the caller's declaration; raise ``ValueError`` when malformed."""
    if not expected_service.strip():
        raise ValueError("expected_service must be a non-empty service name")
    if not minimum_supported.strip():
        raise ValueError("minimum_supported must be a non-empty PEP 440 specifier set")
    # InvalidSpecifier and InvalidVersion are ValueError subclasses: a malformed
    # declaration is the caller's bug and surfaces as ValueError.
    specifier = SpecifierSet(minimum_supported)
    recommended = (
        Version(recommended_minimum) if recommended_minimum is not None else None
    )
    return specifier, recommended


def _verdict(
    code: Optional[IssuerCode],
    reason: str,
    observed_version: Optional[str],
    expected: str,
    below_recommended: bool = False,
) -> IssuerCompatibility:
    """Build a verdict whose status follows from *code* (``None``: compatible)."""
    status: IssuerStatus = "compatible" if code is None else CODE_STATUS[code]
    return IssuerCompatibility(
        status, code, reason, observed_version, expected, below_recommended
    )


def _judge_version(
    raw: str,
    specifier: SpecifierSet,
    recommended: Optional[Version],
    expected: str,
) -> IssuerCompatibility:
    """Judge a non-empty issuer version string against the declared floors."""
    shown = display_untrusted(raw)
    try:
        version = Version(raw)
    except InvalidVersion:
        reason = f"issuer version {shown} is not a PEP 440 version"
        return _verdict(ISSUER_META_VERSION_MISSING, reason, shown, expected)
    if not specifier.contains(version, prereleases=True):
        reason = f"issuer version {shown} is outside {expected!r}"
        return _verdict(ISSUER_VERSION_UNSUPPORTED, reason, shown, expected)
    if recommended is not None and version < recommended:
        reason = (
            f"issuer version {shown} is supported but below the recommended "
            f"{str(recommended)!r}"
        )
        return _verdict(None, reason, shown, expected, below_recommended=True)
    return _verdict(
        None, f"issuer version {shown} satisfies {expected!r}", shown, expected
    )


def _judge_observation(
    meta: IssuerMetaObservation,
    expected_service: str,
    specifier: SpecifierSet,
    recommended: Optional[Version],
    expected: str,
) -> IssuerCompatibility:
    """Check identity first, then the version."""
    if meta.service != expected_service or meta.contract_name != expected_service:
        reason = (
            f"issuer identifies as service={display_untrusted(meta.service)}, "
            f"contract.name={display_untrusted(meta.contract_name)}; "
            f"expected {display_untrusted(expected_service)}"
        )
        return _verdict(ISSUER_IDENTITY_MISMATCH, reason, None, expected)
    if not meta.version:
        reason = "issuer /meta carries no version"
        return _verdict(ISSUER_META_VERSION_MISSING, reason, None, expected)
    return _judge_version(meta.version, specifier, recommended, expected)


def evaluate_issuer_compatibility(
    meta: Optional[IssuerMetaObservation],
    *,
    expected_service: str,
    minimum_supported: str,
    recommended_minimum: Optional[str],
    error: Optional[IssuerFetchError],
) -> IssuerCompatibility:
    """Judge one issuer observation against a declared requirement.

    Exactly one of *meta* and *error* must be given. Every argument after
    *meta* is keyword-only and has no default: the caller declares the
    expected service and its floors.

    Args:
        meta: The observed ``/meta`` identity, or ``None`` when the fetch
            failed.
        expected_service: The name both ``service`` and ``contract.name``
            must equal.
        minimum_supported: PEP 440 specifier set, e.g. ``">=1.2.0,<2.0.0"``.
        recommended_minimum: Version below which a compatible issuer is
            flagged ``below_recommended``, or ``None``.
        error: The fetch failure, or ``None`` when *meta* was read.

    Returns:
        The verdict. Never raises on issuer-supplied data.

    Raises:
        ValueError: The declaration is malformed, or not exactly one of
            *meta* and *error* is given.
    """
    specifier, recommended = _parse_requirement(
        expected_service, minimum_supported, recommended_minimum
    )
    expected = minimum_supported.strip()
    if error is not None:
        if meta is not None:
            raise ValueError("pass exactly one of meta and error")
        return _verdict(error.code, error.reason, None, expected)
    if meta is None:
        raise ValueError("pass exactly one of meta and error")
    return _judge_observation(meta, expected_service, specifier, recommended, expected)
