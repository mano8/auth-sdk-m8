"""Tests for auth_sdk_m8.security.consumer_auth — per-consumer primitives (9.1).

Covers the framework-agnostic verification building blocks: salted-hash
credentials, the encoded round-trip load path, scope grants (deny-by-default),
and the registry's authenticate/authorize flow including the no-enumeration
guarantee. The FastAPI dependency that wires these into a route is exercised in
``test_security_guards.py``.
"""

import secrets as stdlib_secrets

import pytest

from auth_sdk_m8.security import consumer_auth
from auth_sdk_m8.security.consumer_auth import (
    INTERNAL_CLIENT_HEADER,
    MAX_DIGESTS_PER_CLIENT,
    ConsumerAuthenticationError,
    ConsumerCredential,
    ConsumerCredentialRegistry,
    ConsumerScope,
    ConsumerScopeError,
)

SECRET_A = "consumer-a-bootstrap-secret-value-0001"
SECRET_B = "consumer-b-bootstrap-secret-value-0002"
FIXED_SALT = bytes(range(16))


# ── module constants ─────────────────────────────────────────────────────────


def test_internal_client_header_value() -> None:
    assert INTERNAL_CLIENT_HEADER == "X-Internal-Client"


def test_consumer_scope_values() -> None:
    # StrEnum members compare equal to and stringify as their raw value.
    assert ConsumerScope.INTROSPECTION == "introspection"
    assert str(ConsumerScope.USER_CREATE) == "user-create"
    assert ConsumerScope.EVENT_STREAM == "event-stream"
    assert ConsumerScope.API_KEY_INTROSPECTION == "api-key-introspection"


def test_api_key_introspection_is_distinct_from_introspection() -> None:
    # Granting JTI-status introspection must never imply the ability to
    # introspect user API keys.
    cred = ConsumerCredential.create("svc-a", SECRET_A, ConsumerScope.INTROSPECTION)

    assert cred.has_scope(ConsumerScope.INTROSPECTION) is True
    assert cred.has_scope(ConsumerScope.API_KEY_INTROSPECTION) is False


def test_api_key_introspection_scope_does_not_imply_introspection() -> None:
    cred = ConsumerCredential.create(
        "svc-a", SECRET_A, ConsumerScope.API_KEY_INTROSPECTION
    )

    assert cred.has_scope(ConsumerScope.API_KEY_INTROSPECTION) is True
    assert cred.has_scope(ConsumerScope.INTROSPECTION) is False


# ── ConsumerCredential.create ────────────────────────────────────────────────


def test_create_hashes_secret_and_keeps_no_plaintext() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    assert cred.client_id == "svc-a"
    assert SECRET_A not in cred.digest
    assert SECRET_A not in cred.encoded_secret
    assert cred.verify_secret(SECRET_A) is True


def test_create_random_salt_differs_per_credential() -> None:
    # Same secret, two credentials → different salt → different digest.
    one = ConsumerCredential.create("svc-a", SECRET_A)
    two = ConsumerCredential.create("svc-a", SECRET_A)
    assert one.salt != two.salt
    assert one.digest != two.digest


def test_create_explicit_salt_is_deterministic() -> None:
    one = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    two = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    assert one.digest == two.digest
    assert one.salt == FIXED_SALT.hex()


@pytest.mark.parametrize("client_id", ["", None])
def test_create_rejects_empty_client_id(client_id) -> None:
    with pytest.raises(ValueError, match="client_id"):
        ConsumerCredential.create(client_id, SECRET_A)


@pytest.mark.parametrize("secret", ["", None])
def test_create_rejects_empty_secret(secret) -> None:
    with pytest.raises(ValueError, match="secret"):
        ConsumerCredential.create("svc-a", secret)


# ── verify_secret ────────────────────────────────────────────────────────────


def test_verify_secret_matches_only_correct_value() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    assert cred.verify_secret(SECRET_A) is True
    assert cred.verify_secret(SECRET_B) is False


@pytest.mark.parametrize("provided", [None, ""])
def test_verify_secret_rejects_missing(provided) -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    assert cred.verify_secret(provided) is False


# ── scopes (deny by default) ─────────────────────────────────────────────────


def test_scopes_default_to_none() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    assert cred.scopes == frozenset()
    assert cred.has_scope(ConsumerScope.INTROSPECTION) is False


def test_single_scope_is_not_split_into_characters() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, ConsumerScope.INTROSPECTION)
    assert cred.scopes == frozenset({"introspection"})
    assert cred.has_scope(ConsumerScope.INTROSPECTION) is True
    assert cred.has_scope("i") is False


def test_single_string_scope_grant() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, "user-create")
    assert cred.has_scope(ConsumerScope.USER_CREATE) is True


def test_iterable_scope_grant() -> None:
    cred = ConsumerCredential.create(
        "svc-a", SECRET_A, [ConsumerScope.INTROSPECTION, "event-stream"]
    )
    assert cred.has_scope(ConsumerScope.INTROSPECTION) is True
    assert cred.has_scope(ConsumerScope.EVENT_STREAM) is True
    assert cred.has_scope(ConsumerScope.USER_CREATE) is False


def test_invalid_scope_type_rejected() -> None:
    with pytest.raises(TypeError, match="scopes must be"):
        ConsumerCredential.create("svc-a", SECRET_A, 123)


# ── encoded round-trip / from_encoded ────────────────────────────────────────


def test_encoded_secret_round_trip() -> None:
    original = ConsumerCredential.create(
        "svc-a", SECRET_A, ConsumerScope.INTROSPECTION, salt=FIXED_SALT
    )
    rebuilt = ConsumerCredential.from_encoded(
        "svc-a", original.encoded_secret, ConsumerScope.INTROSPECTION
    )
    assert rebuilt.digest == original.digest
    assert rebuilt.salt == original.salt
    assert rebuilt.verify_secret(SECRET_A) is True
    assert rebuilt.has_scope(ConsumerScope.INTROSPECTION) is True


def test_encoded_secret_format() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    assert cred.encoded_secret == f"sha256${FIXED_SALT.hex()}${cred.digest}"


@pytest.mark.parametrize(
    "encoded",
    [
        "md5$0011$abcd",  # wrong algorithm
        "sha256$$abcd",  # empty salt
        "sha256$0011$",  # empty digest
        "sha256",  # no separators at all
    ],
)
def test_from_encoded_rejects_malformed(encoded) -> None:
    with pytest.raises(ValueError, match="sha256"):
        ConsumerCredential.from_encoded("svc-a", encoded)


@pytest.mark.parametrize(
    "encoded",
    [
        "sha256$zz$abcd",  # salt not hex
        "sha256$0011$zz",  # digest not hex
    ],
)
def test_from_encoded_rejects_non_hex(encoded) -> None:
    with pytest.raises(ValueError, match="hex"):
        ConsumerCredential.from_encoded("svc-a", encoded)


# ── ConsumerCredentialRegistry: construction ─────────────────────────────────


def test_registry_register_and_client_ids() -> None:
    registry = ConsumerCredentialRegistry()
    registry.register(ConsumerCredential.create("svc-a", SECRET_A))
    chained = registry.register(ConsumerCredential.create("svc-b", SECRET_B))
    assert chained is registry  # register returns self for chaining
    assert registry.client_ids == frozenset({"svc-a", "svc-b"})


def test_registry_rejects_duplicate_client_id() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    dupe = ConsumerCredential.create("svc-a", SECRET_B)
    with pytest.raises(ValueError, match="duplicate consumer credential"):
        ConsumerCredentialRegistry([cred, dupe])


def test_registry_get() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    registry = ConsumerCredentialRegistry([cred])
    assert registry.get("svc-a") is cred
    assert registry.get("absent") is None


def test_from_secrets_bare_and_scoped() -> None:
    registry = ConsumerCredentialRegistry.from_secrets(
        {
            "svc-a": SECRET_A,
            "svc-b": (SECRET_B, ConsumerScope.USER_CREATE),
        }
    )
    assert registry.verify("svc-a", SECRET_A).scopes == frozenset()
    assert registry.get("svc-b").has_scope(ConsumerScope.USER_CREATE) is True


def test_from_encoded_bare_and_scoped() -> None:
    enc_a = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    enc_b = ConsumerCredential.create("svc-b", SECRET_B, salt=FIXED_SALT)
    registry = ConsumerCredentialRegistry.from_encoded(
        {
            "svc-a": enc_a.encoded_secret,
            "svc-b": (enc_b.encoded_secret, [ConsumerScope.INTROSPECTION]),
        }
    )
    assert registry.verify("svc-a", SECRET_A).client_id == "svc-a"
    assert registry.get("svc-b").has_scope(ConsumerScope.INTROSPECTION) is True


# ── verify (authentication only, no enumeration) ─────────────────────────────


def _two_consumer_registry() -> ConsumerCredentialRegistry:
    return ConsumerCredentialRegistry.from_secrets(
        {
            "svc-a": (SECRET_A, ConsumerScope.INTROSPECTION),
            "svc-b": (SECRET_B, ConsumerScope.USER_CREATE),
        }
    )


def test_verify_success_returns_credential() -> None:
    registry = _two_consumer_registry()
    matched = registry.verify("svc-a", SECRET_A)
    assert matched is not None
    assert matched.client_id == "svc-a"


def test_verify_wrong_secret_returns_none() -> None:
    registry = _two_consumer_registry()
    assert registry.verify("svc-a", "wrong-secret") is None


def test_consumer_a_cannot_use_consumer_b_secret() -> None:
    registry = _two_consumer_registry()
    # B's secret against A's id must not authenticate.
    assert registry.verify("svc-a", SECRET_B) is None
    assert registry.verify("svc-b", SECRET_A) is None


@pytest.mark.parametrize("client_id", ["unknown", None, ""])
def test_verify_unknown_client_returns_none(client_id) -> None:
    registry = _two_consumer_registry()
    assert registry.verify(client_id, SECRET_A) is None


# ── authorize (authentication + scope) ───────────────────────────────────────


def test_authorize_without_required_scope() -> None:
    registry = _two_consumer_registry()
    cred = registry.authorize("svc-a", SECRET_A)
    assert cred.client_id == "svc-a"


def test_authorize_with_matching_scope() -> None:
    registry = _two_consumer_registry()
    cred = registry.authorize("svc-a", SECRET_A, ConsumerScope.INTROSPECTION)
    assert cred.client_id == "svc-a"


def test_authorize_bad_secret_raises_authentication_error() -> None:
    registry = _two_consumer_registry()
    with pytest.raises(ConsumerAuthenticationError, match="unknown consumer"):
        registry.authorize("svc-a", "nope", ConsumerScope.INTROSPECTION)


def test_authorize_unknown_client_raises_authentication_error() -> None:
    registry = _two_consumer_registry()
    with pytest.raises(ConsumerAuthenticationError):
        registry.authorize("ghost", SECRET_A)


def test_authorize_scope_violation_raises_scope_error() -> None:
    registry = _two_consumer_registry()
    # svc-a is introspection-only; user-create must be denied.
    with pytest.raises(ConsumerScopeError, match="lacks scope 'user-create'"):
        registry.authorize("svc-a", SECRET_A, ConsumerScope.USER_CREATE)


# ── rotation overlap: two digests per client id (T34c) ───────────────────────

SECRET_NEXT = "consumer-a-bootstrap-secret-value-next"
OTHER_SALT = bytes(range(16, 32))


def _overlap_credential() -> ConsumerCredential:
    old = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    new = ConsumerCredential.create("svc-a", SECRET_NEXT, salt=OTHER_SALT)
    return ConsumerCredential.from_encoded(
        "svc-a",
        [old.encoded_secret, new.encoded_secret],
        ConsumerScope.INTROSPECTION,
    )


def _count_comparisons(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    original = stdlib_secrets.compare_digest

    def spy(a: str, b: str) -> bool:
        calls.append((a, b))
        return original(a, b)

    monkeypatch.setattr(consumer_auth.secrets, "compare_digest", spy)
    return calls


def test_max_digests_per_client_is_two() -> None:
    assert MAX_DIGESTS_PER_CLIENT == 2


def test_overlap_either_secret_verifies_and_no_other() -> None:
    cred = _overlap_credential()
    assert cred.digest_count == 2
    assert cred.verify_secret(SECRET_A) is True
    assert cred.verify_secret(SECRET_NEXT) is True
    assert cred.verify_secret(SECRET_B) is False
    assert cred.verify_secret("") is False


def test_overlap_order_does_not_matter() -> None:
    old = ConsumerCredential.create("svc-a", SECRET_A)
    new = ConsumerCredential.create("svc-a", SECRET_NEXT)
    cred = ConsumerCredential.from_encoded(
        "svc-a", [new.encoded_secret, old.encoded_secret]
    )
    assert cred.verify_secret(SECRET_A) is True
    assert cred.verify_secret(SECRET_NEXT) is True


@pytest.mark.parametrize("provided", [SECRET_A, SECRET_NEXT, SECRET_B])
def test_overlap_compares_both_digests_on_match_and_mismatch(
    monkeypatch: pytest.MonkeyPatch, provided: str
) -> None:
    cred = _overlap_credential()
    calls = _count_comparisons(monkeypatch)
    cred.verify_secret(provided)
    # Never stops at the first match: both held digests are compared.
    assert [digest for _, digest in calls] == [cred.digest, cred.next_digest]


@pytest.mark.parametrize("provided", [SECRET_A, SECRET_B])
def test_single_digest_is_padded_to_the_same_comparison_count(
    monkeypatch: pytest.MonkeyPatch, provided: str
) -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    calls = _count_comparisons(monkeypatch)
    cred.verify_secret(provided)
    assert len(calls) == MAX_DIGESTS_PER_CLIENT


def test_single_digest_padding_never_adds_a_match() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    assert cred.digest_count == 1
    assert cred.next_digest is None and cred.next_salt is None
    assert cred.verify_secret(SECRET_A) is True
    assert cred.verify_secret(SECRET_B) is False


@pytest.mark.parametrize("client_id", ["svc-a", "svc-overlap", "ghost"])
def test_registry_verify_runs_the_same_comparison_count(
    monkeypatch: pytest.MonkeyPatch, client_id: str
) -> None:
    # Known single digest, known overlap and unknown id all cost the same.
    overlap = _overlap_credential()
    registry = ConsumerCredentialRegistry(
        [
            ConsumerCredential.create("svc-a", SECRET_A),
            ConsumerCredential.from_encoded(
                "svc-overlap", list(overlap.encoded_secrets)
            ),
        ]
    )
    calls = _count_comparisons(monkeypatch)
    registry.verify(client_id, "wrong-secret")
    assert len(calls) == MAX_DIGESTS_PER_CLIENT


def test_three_encoded_digests_are_refused() -> None:
    encoded = [
        ConsumerCredential.create("svc-a", secret).encoded_secret
        for secret in (SECRET_A, SECRET_B, SECRET_NEXT)
    ]
    with pytest.raises(ValueError, match="between 1 and 2"):
        ConsumerCredential.from_encoded("svc-a", encoded)
    with pytest.raises(ValueError, match="between 1 and 2"):
        ConsumerCredentialRegistry.from_encoded({"svc-a": encoded})


def test_empty_encoded_list_is_refused() -> None:
    with pytest.raises(ValueError, match="between 1 and 2"):
        ConsumerCredential.from_encoded("svc-a", [])


def test_repeated_encoded_digest_is_refused() -> None:
    encoded = ConsumerCredential.create("svc-a", SECRET_A).encoded_secret
    with pytest.raises(ValueError, match="repeats a value"):
        ConsumerCredential.from_encoded("svc-a", [encoded, encoded])


def test_same_digest_under_another_salt_is_refused() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    twin = f"sha256${OTHER_SALT.hex()}${cred.digest.upper()}"
    with pytest.raises(ValueError, match="repeats a digest"):
        ConsumerCredential.from_encoded("svc-a", [cred.encoded_secret, twin])


@pytest.mark.parametrize("bad", ["md5$00$ab", "sha256$zz$ab"])
def test_a_malformed_second_digest_is_refused(bad: str) -> None:
    good = ConsumerCredential.create("svc-a", SECRET_A).encoded_secret
    with pytest.raises(ValueError):
        ConsumerCredential.from_encoded("svc-a", [good, bad])


@pytest.mark.parametrize("material", [123, ["sha256$00$ab", 7], {"a": 1}])
def test_non_string_material_is_refused(material: object) -> None:
    with pytest.raises(TypeError, match="list of at most two"):
        ConsumerCredential.from_encoded("svc-a", material)  # type: ignore[arg-type]


def test_encoded_secrets_round_trip_both_digests() -> None:
    cred = _overlap_credential()
    assert cred.encoded_secret == cred.encoded_secrets[0]
    rebuilt = ConsumerCredential.from_encoded("svc-a", list(cred.encoded_secrets))
    assert rebuilt.held_digests == cred.held_digests
    assert rebuilt.verify_secret(SECRET_NEXT) is True


def test_single_digest_encoded_secrets_has_one_entry() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A, salt=FIXED_SALT)
    assert cred.encoded_secrets == (cred.encoded_secret,)


def test_create_with_two_secrets() -> None:
    cred = ConsumerCredential.create("svc-a", [SECRET_A, SECRET_NEXT], salt=FIXED_SALT)
    assert cred.salt == FIXED_SALT.hex()
    assert cred.next_salt is not None and cred.next_salt != cred.salt
    assert cred.verify_secret(SECRET_A) is True
    assert cred.verify_secret(SECRET_NEXT) is True
    assert cred.verify_secret(SECRET_B) is False


@pytest.mark.parametrize(
    ("secret", "error", "match"),
    [
        ([SECRET_A, SECRET_A], ValueError, "repeats a value"),
        ([SECRET_A, ""], ValueError, "non-empty"),
        ([SECRET_A, SECRET_B, SECRET_NEXT], ValueError, "between 1 and 2"),
    ],
)
def test_create_refuses_bad_secret_lists(secret, error, match) -> None:
    with pytest.raises(error, match=match):
        ConsumerCredential.create("svc-a", secret)


def test_half_set_next_digest_is_refused() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    with pytest.raises(ValueError, match="set together"):
        ConsumerCredential("svc-a", cred.digest, cred.salt, next_digest=cred.digest)


def test_constructor_refuses_a_repeated_pair() -> None:
    cred = ConsumerCredential.create("svc-a", SECRET_A)
    with pytest.raises(ValueError, match="repeats a digest"):
        ConsumerCredential(
            "svc-a",
            cred.digest,
            cred.salt,
            next_digest=cred.digest,
            next_salt=cred.salt,
        )


def test_registry_still_refuses_a_duplicate_id_during_overlap() -> None:
    overlap = _overlap_credential()
    with pytest.raises(ValueError, match="duplicate consumer credential"):
        ConsumerCredentialRegistry(
            [overlap, ConsumerCredential.create("svc-a", SECRET_B)]
        )


def test_registry_from_encoded_accepts_a_list_and_reports_overlaps() -> None:
    overlap = _overlap_credential()
    single = ConsumerCredential.create("svc-b", SECRET_B)
    registry = ConsumerCredentialRegistry.from_encoded(
        {
            "svc-a": (list(overlap.encoded_secrets), [ConsumerScope.INTROSPECTION]),
            "svc-b": single.encoded_secret,
        }
    )
    assert registry.overlapping_client_ids == frozenset({"svc-a"})
    assert registry.authorize("svc-a", SECRET_A, ConsumerScope.INTROSPECTION)
    assert registry.authorize("svc-a", SECRET_NEXT, ConsumerScope.INTROSPECTION)
    assert registry.verify("svc-a", SECRET_B) is None
    assert registry.verify("svc-b", SECRET_B) is not None


def test_registry_from_secrets_accepts_a_list() -> None:
    registry = ConsumerCredentialRegistry.from_secrets(
        {"svc-a": [SECRET_A, SECRET_NEXT]}
    )
    assert registry.overlapping_client_ids == frozenset({"svc-a"})
    assert registry.verify("svc-a", SECRET_NEXT) is not None


def test_single_digest_registry_reports_no_overlap() -> None:
    assert _two_consumer_registry().overlapping_client_ids == frozenset()
