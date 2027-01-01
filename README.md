# auth-sdk-m8

![CI/CD](https://github.com/mano8/auth-sdk-m8/actions/workflows/CI.yaml/badge.svg?branch=main)
[![PyPI version](https://img.shields.io/pypi/v/auth-sdk-m8)](https://pypi.org/project/auth-sdk-m8/)
[![Python](https://img.shields.io/pypi/pyversions/auth-sdk-m8)](https://pypi.org/project/auth-sdk-m8/)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/auth-sdk-m8?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/auth-sdk-m8)
[![codecov](https://codecov.io/gh/mano8/auth-sdk-m8/graph/badge.svg?token=TF6OGIHOGF)](https://codecov.io/gh/mano8/auth-sdk-m8)
[![Codacy Badge](https://app.codacy.com/project/badge/Grade/8b8e9726b0f8441ea480902ea8910812)](https://app.codacy.com/gh/mano8/auth-sdk-m8/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade)

Shared authentication schemas, JWT validation, and FastAPI base components for any service that issues or validates JWT tokens. Supports Python 3.11 – 3.14.

Companion SDK to [fa-auth-m8](https://github.com/mano8/fa-auth-m8) — install in any FastAPI service that needs to validate tokens from the fa-auth-m8 authentication service. Provides Pydantic schemas, JWT validation, `CommonSettings`, the fa-auth SSE event-stream bridge client, and optional Prometheus metrics.

---

## Summary

- [Installation](#installation)
- [Secure-by-default (1.0.0)](#secure-by-default-100)
- [Deployment modes](#deployment-modes)
  - [HS256 — symmetric](#hs256--symmetric-opt-in-single-service-or-monolith)
  - [RS256 — issuer side](#rs256--asymmetric-issuer-side-auth_user_service)
  - [RS256 — consumer JWKS](#rs256--asymmetric-consumer-side-jwks-recommended)
  - [RS256 — consumer offline](#rs256--asymmetric-consumer-offline-static-public-key-file)
  - [ES256 — ECDSA](#es256--ecdsa-drop-in-for-rs256)
- [FastAPI integration](#fastapi-integration)
- [Service metadata & liveness routes](#service-metadata--liveness-routes-meta--ping)
- [Startup config validation](#startup-config-validation)
- [Service role](#service-role-auth_service_role)
- [Asymmetric key-strength enforcement](#asymmetric-key-strength-enforcement)
- [Response security headers](#response-security-headers)
- [Strict production mode](#strict-production-mode)
- [Defaults by layer](#defaults-by-layer)
- [Token modes](#token-modes)
- [Chrome extension / native-app OAuth support](#chrome-extension--native-app-oauth-support)
- [Auth degradation policy](#auth-degradation-policy)
- [Issuer / audience enforcement](#issuer--audience-enforcement)
- [Refresh token rotation](#refresh-token-rotation)
- [Observability hooks](#observability-hooks)
- [Prometheus metrics](#prometheus-metrics)
- [Auth event stream (SSE bridge)](#auth-event-stream-sse-bridge)
- [Package layout](#package-layout)
- [Architecture note](#architecture-note)

---

## Installation

```bash
pip install auth-sdk-m8 --upgrade
```

Install only what your service needs:

| Extra | Installs | Use when |
| --- | --- | --- |
| *(none)* | `pydantic`, `email-validator` | schemas only |
| `[security]` | `PyJWT`, `cryptography` | JWT validation |
| `[fastapi]` | `fastapi` | cookie helpers, `BaseController` |
| `[config]` | `pydantic-settings` | `CommonSettings` base class |
| `[events]` | `httpx` | fa-auth SSE event-stream client |
| `[issuer]` | `httpx`, `anyio`, `packaging` | issuer `/meta` client and compatibility verdict |
| `[redis]` | `redis` | JTI blacklist (`AccessTokenBlacklist`) |
| `[db]` | `sqlmodel`, `sqlalchemy` | `TimestampMixin`, DB error parsing |
| `[mysql]` | `pymysql` | MySQL driver |
| `[postgres]` | `psycopg2-binary` | PostgreSQL driver |
| `[observability]` | `prometheus-client`, `fastapi` | Prometheus metrics middleware |
| `[all]` | everything | full feature set |

```bash
pip install "auth-sdk-m8[security,fastapi,config,db,mysql]"
```

---

## Canonical fixture matrix (3.1.0, FIXTURE-01, §5.5)

`auth_sdk_m8.testing.load_authorization_fixture_matrix()` returns the single
versioned, checksummed JSON fixture matrix this SDK release publishes as
package data (`auth_sdk_m8/testing/authorization_matrix.json`). `fastapi-m8`
and `fa-auth-m8` consume it as an installed dependency; `security-tests-m8`
vendors the same JSON (checked in with its own version/checksum metadata) so
the harness stays SDK-free. Every consumer verifies `schema_version` and
`checksum_sha256` and fails closed on drift or a hand-edit rather than
silently trusting stale expectations.

Schema version `2` (additive over `1`) covers: the role/flag and
minimum-role decision matrices; canonical JWT fixtures; session-revoked
events (v1/v2); JTI-status introspection fixtures (v1/v2, including a
subject-mismatch case and an unsupported-schema-version probe);
API-key introspection request/response shapes plus the issuer- and
consumer-side HTTP status matrix; local-vs-remote `ApiKeyPrincipal`
equivalence pairs; and the audience/access-mode/capability-ceiling policy
decision table. Regenerate with
`python scripts/generate_authorization_fixture_matrix.py` and commit the
result — `tests/test_fixture_matrix.py` fails if the checked-in file drifts
from what the generator currently produces.

---

## Authorization contract and canonicity (3.0.0)

**3.0.0 introduces the canonical role/flag invariant.** The SDK now enforces `is_superuser <=> role == SUPERADMIN` across token validation, payload creation, and `UserModel` construction. Tokens with mismatched role/flag pairs are rejected. Migrating from 2.x requires reissuing tokens via `fa-auth-m8 >=2.0.0`.

**`SELECTED_DB` gains `"Mariadb"`** (`Literal["Mysql", "Mariadb", "Postgres"]`). MariaDB and MySQL share the `mysql+pymysql` driver family — the built `SQLALCHEMY_DATABASE_URI` is identical for both — but they are distinct declared dialects: `"Mysql"` names a real MySQL server only. **Breaking:** deployments running MariaDB that currently declare `SELECTED_DB=Mysql` must change the setting to `SELECTED_DB=Mariadb` before upgrading the issuer to `fa-auth-m8 >=2.0.0`, which fails startup on a declared/actual dialect mismatch.

---

## Secure-by-default (1.0.0)

**1.0.0 was a breaking release.** The most secure design is now the default; operators opt out via
config. Three defaults changed:

| Finding | Secure default (1.0.0) | Opt-out |
| --- | --- | --- |
| **F2 — algorithm** | `ACCESS_TOKEN_ALGORITHM=RS256` (asymmetric / JWKS) | `ACCESS_TOKEN_ALGORITHM=HS256` (+ `ACCESS_SECRET_KEY`) |
| **F1 — token binding** | `TOKEN_STRICT_VALIDATION=true` — `iss`/`aud` enforced; `TOKEN_ISSUER` + `TOKEN_AUDIENCE` **required at boot** | `TOKEN_STRICT_VALIDATION=false` (single-service/dev) |
| **F3 — event bus** | `EVENT_SIGNING_ENABLED=true` — payloads HMAC-signed; `EVENT_SIGNING_KEY` **required at boot** | `EVENT_SIGNING_ENABLED=false`, or `EVENT_SIGNING_ACCEPT_UNSIGNED=true` during rollout |

A service that relied on the old implicit `HS256` default, or that ran without `TOKEN_ISSUER` /
`TOKEN_AUDIENCE` / `EVENT_SIGNING_KEY`, will now **fail closed at startup** until it either adopts the
secure posture (recommended) or sets the opt-out. Refresh tokens are always `HS256` (internal,
symmetric) and `TOKEN_ALGORITHM` is never propagated to `REFRESH_TOKEN_ALGORITHM`.

**Migrating an existing HS256 / permissive deployment:**

1. Stay on HS256 for now: set `ACCESS_TOKEN_ALGORITHM=HS256`. Move to RS256 when ready (below).
2. Set `TOKEN_ISSUER` and `TOKEN_AUDIENCE` on every service (both issuer and consumers must agree),
   or set `TOKEN_STRICT_VALIDATION=false` if you genuinely have no cross-service boundary.
3. Distribute a shared `EVENT_SIGNING_KEY` to all event-bus publishers and subscribers; roll out
   with `EVENT_SIGNING_ACCEPT_UNSIGNED=true`, then flip it back to `false` once every publisher signs.
   Set `EVENT_SIGNING_ENABLED=false` only if you do not use the event bus.

---

## Deployment modes

| Mode | When to use |
| ---- | ----------- |
| **RS256 / ES256 — JWKS** | **Default.** Multiple independent consumers — each fetches the public key dynamically; recommended for most multi-service setups |
| **RS256 / ES256 — offline** | Air-gapped or embedded deployments where the JWKS endpoint is unreachable |
| **HS256** | Opt-in. Single service or tight monolith — all services share the same secret |

### HS256 — symmetric (opt-in: single-service or monolith)

Every service shares the same secret. Simple to set up; not recommended when consumers are
maintained by different teams. **Since 1.0.0 HS256 is opt-in** — you must set
`ACCESS_TOKEN_ALGORITHM=HS256` explicitly (the default is `RS256`).

#### .env

```ini
ACCESS_TOKEN_ALGORITHM=HS256
ACCESS_SECRET_KEY=your-strong-secret-key
REFRESH_SECRET_KEY=your-strong-refresh-secret
# Strict iss/aud binding is on by default — set both, or opt out:
TOKEN_ISSUER=https://auth.example.com
TOKEN_AUDIENCE=https://api.example.com
# TOKEN_STRICT_VALIDATION=false   # single-service/dev opt-out instead of iss/aud
```

#### Settings

```python
from pathlib import Path
from pydantic_settings import SettingsConfigDict
from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.utils.paths import find_dotenv


class Settings(CommonSettings):
    ENV_FILE_DIR = Path(__file__).resolve().parent
    model_config = SettingsConfigDict(
        env_file=find_dotenv(ENV_FILE_DIR),
        env_file_encoding="utf-8",
    )


settings = Settings()
```

#### Validate a token

```python
from auth_sdk_m8.core.exceptions import InvalidToken
from auth_sdk_m8.security import build_access_validator

validator = build_access_validator(settings)  # create once at module level

try:
    payload = validator.validate_access_token(bearer_token)
    print(payload.sub, payload.role)
except InvalidToken:
    ...
```

---

### RS256 — asymmetric, issuer side (`auth_user_service`)

The auth service holds the private key and publishes a JWKS endpoint.
Consumer services never receive the private key.

#### Generate keys

```bash
openssl genrsa -out keys/private.pem 2048
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
```

#### docker-compose.yml (auth service)

```yaml
environment:
  ACCESS_TOKEN_ALGORITHM: RS256
  REFRESH_TOKEN_ALGORITHM: HS256
  ACCESS_KEY_ID: main-2026-01
  ACCESS_PRIVATE_KEY_FILE: /opt/keys/private.pem
  ACCESS_PUBLIC_KEY_FILE: /opt/keys/public.pem
volumes:
  - ./keys:/opt/keys:ro
```

#### .env (auth service)

```ini
ACCESS_TOKEN_ALGORITHM=RS256
REFRESH_TOKEN_ALGORITHM=HS256
ACCESS_KEY_ID=main-2026-01
ACCESS_PRIVATE_KEY_FILE=/opt/keys/private.pem
ACCESS_PUBLIC_KEY_FILE=/opt/keys/public.pem
```

> Keys are loaded from disk at startup via `ACCESS_PRIVATE_KEY_FILE` /
> `ACCESS_PUBLIC_KEY_FILE`. Inline PEM strings in env vars are **not supported** —
> newline escaping breaks silently across shells and orchestrators.

---

### RS256 — asymmetric, consumer side (JWKS, recommended)

Consumers fetch the public key dynamically from the auth service JWKS endpoint.
No key files needed. Supports zero-downtime key rotation.

#### .env (consumer service)

```ini
ACCESS_TOKEN_ALGORITHM=RS256
JWKS_URI=http://auth_user_service:8000/user/.well-known/jwks.json
JWKS_CACHE_TTL_SECONDS=300
```

`build_access_validator` automatically uses `JwksKeyResolver` when `JWKS_URI` is set:

```python
# No key file needed — the validator fetches the public key from JWKS.
validator = build_access_validator(settings)
payload = validator.validate_access_token(bearer_token)
```

On an unknown `kid` the resolver refreshes once before raising, so key rotation on the issuer
side is transparent to consumers with no restart required. A multi-key JWKS response (the
issuer's dual-key overlap window — see its `SECURITY.md`) is cached in full: every `kid` in the
response gets its own cache entry, so a token signed under either the current or the `_OLD` key
verifies. If the key material behind an already-cached `kid` changes — a re-issued key under a
reused `ACCESS_KEY_ID` — a verification failure triggers one throttled refresh-and-retry instead
of waiting out `JWKS_CACHE_TTL_SECONDS`; a flood of forged signatures still costs at most one
fetch per refresh interval.

---

### RS256 — asymmetric, consumer offline (static public key file)

For air-gapped or embedded deployments where the JWKS endpoint is unreachable.

#### .env (consumer)

```ini
ACCESS_TOKEN_ALGORITHM=RS256
ACCESS_PUBLIC_KEY_FILE=/opt/keys/public.pem
```

Mount only the public key — never the private key — to consumer containers:

```yaml
volumes:
  - ./keys/public.pem:/opt/keys/public.pem:ro
```

### ES256 — ECDSA (drop-in for RS256)

ES256 works identically to RS256 in all three modes above. Replace `RS256` with `ES256` and generate a P-256 EC key pair:

```bash
openssl ecparam -genkey -name prime256v1 -noout -out keys/private.pem
openssl ec -in keys/private.pem -pubout -out keys/public.pem
```

`CommonSettings` enforces P-256 (secp256r1) at startup — other curves are rejected. Use ES256 when smaller key sizes and faster signature verification matter.

---

## FastAPI integration

### Token validation dependency

Consumer services validate tokens locally and check revocation via HTTP (not direct Redis access).
See `examples/fastapi_service/core/deps.py` in [fa-auth-m8](https://github.com/mano8/fa-auth-m8)
for the full reference implementation. The key pieces:

```python
from typing import Annotated
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from auth_sdk_m8.core.exceptions import InvalidToken
from auth_sdk_m8.schemas.user import UserModel
from auth_sdk_m8.security import build_access_validator

oauth2 = OAuth2PasswordBearer(tokenUrl="/user/login/access-token")
TokenDep = Annotated[str, Depends(oauth2)]

_validator = build_access_validator(settings)  # module-level singleton


async def get_current_user(token: TokenDep) -> UserModel:
    try:
        payload = _validator.validate_access_token(token)
    except InvalidToken as exc:
        raise HTTPException(
            status_code=403, detail="Could not validate credentials."
        ) from exc
    # Revocation: call auth service HTTP endpoint (not Redis directly)
    # See RemoteRevocationClient in fa-auth-m8 examples/fastapi_service/core/revocation.py
    return UserModel(
        **{
            **payload.model_dump(exclude={"sub", "jti", "exp", "type"}),
            "id": payload.sub,
        }
    )
```

> **Redis isolation:** consumer services must not connect to auth Redis.
> Use `POST /private/v1/jti-status` on the auth service instead (see [fa-auth-m8](https://github.com/mano8/fa-auth-m8)).

### Startup config validation

Call `check_config_health` inside the FastAPI lifespan to surface misconfigurations before the
first request:

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI
from auth_sdk_m8.core.config import check_config_health
import logging

_logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    check_config_health(settings, _logger)  # raises ConfigurationError on fatal issues
    yield


app = FastAPI(lifespan=lifespan)
```

Checks performed:

| Condition | Severity |
| --- | --- |
| RS256/ES256 without `ACCESS_PUBLIC_KEY_FILE` or `JWKS_URI` | **fatal** |
| `JWKS_URI` set but algorithm is `HS256` | warning |
| `AUTH_SERVICE_ROLE=consumer` with `ACCESS_PRIVATE_KEY_FILE` | **fatal** |
| `AUTH_SERVICE_ROLE=issuer` with asymmetric algorithm but no private key | **fatal** |
| `AUTH_SERVICE_ROLE=issuer` with `JWKS_URI` set | warning (fatal under `STRICT_PRODUCTION_MODE`) |
| `AUTH_SERVICE_ROLE=issuer` + `TOKEN_MODE=stateful/hybrid` without Redis credentials | **fatal** (via `_enforce_redis_for_issuers`) |
| `JWKS_CACHE_TTL_SECONDS` below 30 s | warning |
| `ENVIRONMENT=production` with `localhost`/`127.0.0.1` in `ALLOWED_ORIGINS` | **fatal** |
| `ENVIRONMENT=production` with `SET_DOCS=true` or `SET_OPEN_API=true` (and **not** `SERVE_DOCS_IN_PRODUCTION`) | warning (fatal under `STRICT_PRODUCTION_MODE`) |
| `ENVIRONMENT=production` with `SERVE_DOCS_IN_PRODUCTION=true` (docs intentionally published) | warning (never fatal — explicit opt-in) |
| `AUTH_SERVICE_ROLE=consumer` + `TOKEN_MODE=stateless` + `DB_HOST` set | warning |
| `STRICT_PRODUCTION_MODE=true` with wildcard `*` in `ALLOWED_ORIGINS` | **fatal** |
| `STRICT_PRODUCTION_MODE=true` with `SESSION_COOKIE_SECURE=false` outside `local` | **fatal** |
| `ENVIRONMENT=production` with `TOKEN_ISSUER` or `TOKEN_AUDIENCE` unset | warning (fatal under `STRICT_PRODUCTION_MODE`) |
| `ALLOWED_HOSTS` not configured in `ENVIRONMENT=production` or under `STRICT_PRODUCTION_MODE` | **fatal** |
| `ALLOWED_HOSTS` contains wildcard `'*'` under `STRICT_PRODUCTION_MODE` | **fatal** |
| `JWKS_URI` / `INTROSPECTION_URL` using `http://` to a dotted host in `staging`/`production` | warning (fatal under `STRICT_PRODUCTION_MODE`) |
| `JWKS_URI` / `INTROSPECTION_URL` using `http://` to a single-label service name, `localhost`, `*.localhost` or loopback | allowed (SV-Q5; no opt-in) |
| `JWKS_URI` / `INTROSPECTION_URL` using `http://` with `ALLOW_INTERNAL_HTTP=true` | allowed (break-glass opt-in) |

---

## Service metadata & liveness routes (`/meta` + `/ping`)

`mount_service_meta` mounts the two standard routes every m8 service should expose, with an
identical shape across the issuer (`fa-auth-m8`) and every consumer. It lives in this platform SDK
because it is the only common dependency of both the issuer and the consumer framework
(`fastapi-m8`). Needs the `fastapi` extra.

| Route | Question | Touches deps? | Cacheable |
| --- | --- | --- | --- |
| `{prefix}/meta` | what version/contract is this service? | no | yes (`Cache-Control`) |
| `{prefix}/ping` | is the process up & serving? | **no** (liveness) | no |

`/meta` is read by clients **pre-auth** to assert compatibility before they do anything else; it
exposes only `service` / `version` / `api_version` / `contract` — never build paths, hostnames,
dependency internals, or secrets. `/ping` is a pure liveness probe — keep it separate from a
dependency-aware `/health` readiness probe so a transient DB/Redis blip cannot trigger a restart.

`/ping` is mounted **once**, at the effective prefix: when `prefix` is set it is served **only** at
`{prefix}/ping` (e.g. `/media/ping`), so it stays reachable behind a prefix-routing reverse proxy
(Traefik forwards only `PathPrefix({prefix})`); when `prefix` is empty it is served at the root
`/ping`. Either way there is a single `ping` operation, and it is **published in the OpenAPI
schema**.

> **Breaking change in 2.0.0.** Before 2.0.0 the root `/ping` was *always* mounted alongside a
> hidden (schema-excluded) `{prefix}/ping` copy. As of 2.0.0 a prefixed service no longer serves the
> root `/ping` — probes must use `{prefix}/ping`. Services with no `API_PREFIX` are unaffected.

```python
from fastapi import FastAPI
from auth_sdk_m8.controllers.meta import mount_service_meta
from auth_sdk_m8.schemas.meta import ServiceContract, ServiceMeta

app = FastAPI()
mount_service_meta(
    app,
    ServiceMeta(
        service="media-service-m8",
        version="1.0.0",
        api_version="v1",
        contract=ServiceContract(
            name="media-service-m8", version="1.0", range=">=1.0.0 <2.0.0"
        ),
    ),
    prefix=settings.API_PREFIX,  # e.g. "/media" → GET /media/meta; "" → GET /meta
)
```

```jsonc
// GET {API_PREFIX}/meta  → 200
{
  "service": "media-service-m8",
  "version": "1.0.0",
  "api_version": "v1",
  "contract": { "name": "media-service-m8", "version": "1.0", "range": ">=1.0.0 <2.0.0" }
}

// GET {API_PREFIX}/ping  → 200   (e.g. /media/ping; root /ping → 404 when a prefix is set)
{ "status": "ok" }
```

**`meta` is a required argument** — a service literally cannot mount the routes without supplying
valid values (provide-or-fail at the call site). Every `ServiceMeta` / `ServiceContract` field is
non-empty (`min_length=1`), so blank values fail validation at construction. The model is pure
Pydantic (no FastAPI import), so non-web SDK users can build/validate meta without the `fastapi`
extra; only `mount_service_meta` needs FastAPI.

> Consumers built on `fastapi-m8` get both routes wired automatically inside `create_app` (sourced
> from `ConsumerServiceSettings`); the issuer `fa-auth-m8` calls `mount_service_meta` directly since
> it does not use the consumer app factory.

`ServiceContract` also has two optional fields, `issuer_minimum_supported` (a PEP 440 specifier
set) and `issuer_recommended_minimum` (one version). A consumer that checks its token issuer at
startup publishes there the issuer versions it requires. When unset they are left out of the
document, so the issuer and older consumers serve the same `/meta` as before. A reader must treat
their absence as *unknown*, never as *compatible*.

---

## Issuer compatibility (`[issuer]`)

Generic building blocks for a consumer that refuses to start against an issuer it does not
support. The SDK holds no service name and no version: the caller declares which issuer it expects
and the floors it needs. Nothing here runs on import, and nothing calls the network unless the
caller does.

```python
import httpx
from auth_sdk_m8.issuer import (
    IssuerFetchError,
    derive_issuer_meta_url,
    evaluate_issuer_compatibility,
    fetch_issuer_meta,
)

# {prefix}/.well-known/jwks.json -> {prefix}/meta
meta_url = derive_issuer_meta_url(settings.JWKS_URI)
async with httpx.AsyncClient() as client:
    # One attempt; the retry policy is the caller's.
    result = await fetch_issuer_meta(meta_url, client=client, timeout=5.0)

verdict = evaluate_issuer_compatibility(
    result if not isinstance(result, IssuerFetchError) else None,
    error=result if isinstance(result, IssuerFetchError) else None,
    expected_service="my-issuer",  # both service and contract.name must equal it
    minimum_supported=">=1.2.0,<2.0.0",  # PEP 440 specifier set
    recommended_minimum="1.3.0",  # or None
)
if not verdict.compatible:
    raise RuntimeError(f"{verdict.code}: {verdict.reason}")
```

- **`derive_issuer_meta_url`** has no separate setting: it keeps the `JWKS_URI`'s scheme, host and
  prefix, so the same `http`/`https` policy applies. It refuses a URI without the
  `/.well-known/jwks.json` suffix, or with a query, a fragment or credentials.
- **`fetch_issuer_meta`** makes one GET with the caller's client: it never follows a redirect,
  reads at most 64 KiB, sends `Accept-Encoding: identity` and `Cache-Control: no-cache`, and sends
  no credentials (client auth, `Authorization`, `Cookie` and `Proxy-Authorization` are dropped).
  It never retries; a timeout, transport error or 502/503/504 returns a retryable
  `issuer-unreachable`, and the retry policy is the caller's.
- **`evaluate_issuer_compatibility`** checks identity before version, so a sibling service at a
  passing version is still refused. Pre-release and local-label versions are judged in PEP 440
  order. Strings read from the issuer are length-capped and `repr`-escaped before they appear in a
  reason.

| Code | Status | Meaning |
| --- | --- | --- |
| *(none)* | `compatible` | identity matches and the version satisfies `minimum_supported`; `below_recommended` flags one older than `recommended_minimum` |
| `issuer-unreachable` | `unknown` | timeout, transport error, 502/503/504 (retryable) |
| `issuer-meta-invalid` | `unknown` | any other status (3xx included), oversized body, not a `/meta` document |
| `issuer-meta-version-missing` | `unknown` | no `version`, or not a PEP 440 version |
| `issuer-identity-mismatch` | `incompatible` | `service` or `contract.name` is not the expected service |
| `issuer-version-unsupported` | `incompatible` | the version is outside `minimum_supported` |

---

## Docs / OpenAPI gating (secure-by-default)

`SET_OPEN_API`, `SET_DOCS`, and `SET_REDOC` keep their `True` defaults for developer
experience, but the interactive API docs (OpenAPI schema, Swagger UI, ReDoc) are **gated off in
production by default**. Rather than reading the raw `SET_*` flags directly, mount your docs
endpoints from the three computed properties, which are the single source of truth every consumer
inherits:

| Property | Value |
| --- | --- |
| `effective_set_open_api` | `SET_OPEN_API` **and not** gated |
| `effective_set_docs` | `SET_DOCS` **and not** gated |
| `effective_set_redoc` | `SET_REDOC` **and not** gated |

where **gated** = production **and not** `SERVE_DOCS_IN_PRODUCTION`.

Production is `ENVIRONMENT == "production"` **or** `STRICT_PRODUCTION_MODE == true`. In production all
three effective flags resolve to `False` regardless of the raw `SET_*` values — **unless** you set
`SERVE_DOCS_IN_PRODUCTION=true` to explicitly publish docs (e.g. a public / open-source API).
Secure-by-default, but the operator can opt in.

```python
from fastapi import FastAPI
from auth_sdk_m8.core.config import CommonSettings

settings = CommonSettings()  # your concrete settings

app = FastAPI(
    openapi_url="/openapi.json" if settings.effective_set_open_api else None,
    docs_url="/docs" if settings.effective_set_docs else None,
    redoc_url="/redoc" if settings.effective_set_redoc else None,
)
```

**Opting back on:** docs are available by default in every non-production environment (`local`,
`development`, `staging`). To serve them **in production**, set `SERVE_DOCS_IN_PRODUCTION=true` (the
raw `SET_*` flags still apply per-endpoint).

> ⚠️ **Risk — never silent.** Publishing docs in production exposes a live interactive
> Swagger/ReDoc console wired to your production server. `check_config_health` **always logs a
> warning** while `SERVE_DOCS_IN_PRODUCTION=true` so the choice is never accidental (it is *not*
> escalated to fatal, even under strict mode — it's your explicit decision).

When the opt-in is **not** set, leaving raw `SET_DOCS`/`SET_OPEN_API` `true` in production also
triggers a `check_config_health` warning (fatal under strict mode), nudging you to disable them.

---

## Service role (`AUTH_SERVICE_ROLE`)

Set `AUTH_SERVICE_ROLE` to declare whether a service issues tokens or only validates them.
`check_config_health` uses this to enforce role-appropriate key configuration.

```ini
# auth_user_service — signs tokens and serves JWKS
AUTH_SERVICE_ROLE=issuer

# any consumer microservice — only validates
AUTH_SERVICE_ROLE=consumer
```

| Role | Allowed | Rejected |
| --- | --- | --- |
| `issuer` | `ACCESS_PRIVATE_KEY_FILE` + `ACCESS_PUBLIC_KEY_FILE` | missing private key with asymmetric algorithm |
| `consumer` | `JWKS_URI` or `ACCESS_PUBLIC_KEY_FILE` | `ACCESS_PRIVATE_KEY_FILE` (private key on a consumer is always fatal) |

---

## Consumer settings mixin (`ConsumerAuthMixin`)

Consumer microservices that use HTTP introspection should mix `ConsumerAuthMixin` into their settings class. It adds `INTROSPECTION_URL` and `PRIVATE_API_SECRET` and enforces that both are set when `TOKEN_MODE` is `stateful` or `hybrid`.

```python
from auth_sdk_m8.core import ConsumerAuthMixin
from auth_sdk_m8.core.config import CommonSettings


class MyServiceSettings(
    ConsumerAuthMixin, CommonSettings
): ...  # your service-specific fields
```

Required fields added by the mixin:

| Field | Type | Description |
| --- | --- | --- |
| `INTROSPECTION_URL` | `AnyHttpUrl \| None` | Full URL of the auth service JTI-status endpoint, e.g. `https://auth.example.com/user/private/v1/jti-status` |
| `PRIVATE_API_SECRET` | `SecretStr \| None` | This consumer's **per-consumer** private-API secret, sent as `X-Internal-Token` alongside its `X-Internal-Client` id (introspection + event-stream). The legacy shared bare-token model is retired |

Both fields default to `None` (stateless mode). The `_require_introspection_for_stateful_consumer` validator raises `ValueError` when `TOKEN_MODE` is `stateful` or `hybrid` and either field is unset.

> `fastapi-m8`'s `ConsumerServiceSettings` already inherits `ConsumerAuthMixin` — you only need to mix it in manually if you build a consumer without fastapi-m8.

---

## Asymmetric key-strength enforcement

`CommonSettings` validates loaded key material at startup:

- **RS256**: minimum **2048-bit** RSA key — smaller keys raise `ValueError` and abort startup.
- **ES256**: requires a **P-256 (secp256r1)** EC key — other curves (P-384, secp256k1, …) are rejected.

This runs for both private keys (issuer) and public keys (consumer with `ACCESS_PUBLIC_KEY_FILE`).
Consumer services using `JWKS_URI` skip this check — key strength is validated by the issuer.

---

## Response security headers

`add_security_headers_middleware(app, settings)` attaches hardening headers to every response,
including errors raised before the route handler. It lives in this platform SDK (not `fastapi-m8`),
so the issuer (`fa-auth-m8`) can use it without importing the consumer-only package. It needs
`fastapi` installed — already true for any FastAPI service; install `auth-sdk-m8[fastapi]` only if
pulling it into a context without FastAPI.

```python
from fastapi import FastAPI
from auth_sdk_m8.security.headers import add_security_headers_middleware
from auth_sdk_m8.core.config import CommonSettings

settings = CommonSettings()
app = FastAPI(...)
add_security_headers_middleware(app, settings)
```

Headers are applied in **three tiers** (the whole layer is suppressed when
`SECURITY_HEADERS_ENABLED=false`):

| Header | When applied |
| --- | --- |
| `X-Content-Type-Options: nosniff` | **Always** (every environment) |
| `X-Frame-Options: DENY` | **Always** (every environment) |
| `Referrer-Policy` | Production-gated: `ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE` |
| `Permissions-Policy` | Production-gated: `ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE` |
| `Strict-Transport-Security` | **Express opt-in only** (`HSTS_ENABLED=true`) — never on local |
| `Content-Security-Policy` | **Express opt-in only** (`CONTENT_SECURITY_POLICY_ENABLED=true`) — never on local |

**Why HSTS and CSP are opt-in, not production-gated.** Both are persisted by the browser and hard
to reverse. HSTS in particular writes a long-lived (`HSTS_MAX_AGE`, default 1 year) HTTPS-only
record for the host — enable it on a stack reachable over plain HTTP or on `localhost` (e.g. while
testing a production-configured build locally) and the browser will force-upgrade `localhost` to
HTTPS and break every local service on that host. So these two headers:

- are **never** inferred from the production gate — you must set `HSTS_ENABLED` /
  `CONTENT_SECURITY_POLICY_ENABLED` explicitly;
- are **never** emitted when `ENVIRONMENT == "local"`, even if you opt in;
- apply independently of `ENVIRONMENT` otherwise (so `staging` with TLS termination can opt in
  without flipping to a production env name). Only enable them behind a TLS-terminating proxy.

The always-on subset is safe everywhere and will not break Swagger/ReDoc or HMR.

**Settings** (via `CommonSettings` or your concrete settings):

| Setting | Default | Description |
| --- | --- | --- |
| `SECURITY_HEADERS_ENABLED` | `True` | Master switch for the whole layer |
| `HSTS_ENABLED` | `False` | Express opt-in for `Strict-Transport-Security` |
| `HSTS_MAX_AGE` | `31536000` | HSTS `max-age` in seconds (`0` also disables it) |
| `HSTS_INCLUDE_SUBDOMAINS` | `True` | Adds `; includeSubDomains` |
| `CONTENT_SECURITY_POLICY_ENABLED` | `False` | Express opt-in for `Content-Security-Policy` |
| `CONTENT_SECURITY_POLICY` | `None` | CSP value; `None` → tight API default (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`) |
| `REFERRER_POLICY` | `"strict-origin-when-cross-origin"` | Referrer policy (production-gated) |
| `PERMISSIONS_POLICY` | `"accelerometer=(), camera=(), …"` | Permissions policy (production-gated) |

---

## Strict production mode

Set `STRICT_PRODUCTION_MODE=true` to escalate security warnings to fatal errors, aborting
startup instead of merely logging. Recommended for staging/production CI gates.

```ini
STRICT_PRODUCTION_MODE=true
SESSION_COOKIE_SECURE=true
SET_DOCS=false
SET_OPEN_API=false
```

What strict mode adds on top of the base `check_config_health` checks:

- `SET_DOCS=true` or `SET_OPEN_API=true` in production → **fatal** (base: warning)
- `AUTH_SERVICE_ROLE=issuer` with `JWKS_URI` set → **fatal** (base: warning)
- Wildcard `*` in `ALLOWED_ORIGINS` → **fatal**
- `SESSION_COOKIE_SECURE=false` outside `ENVIRONMENT=local` → **fatal**
- `TOKEN_ISSUER` or `TOKEN_AUDIENCE` not set in production → **fatal** (base: warning)
- `ALLOWED_HOSTS` not configured → **fatal** (base: fatal in production only)
- `ALLOWED_HOSTS` contains wildcard `'*'` → **fatal**
- `JWKS_URI` / `INTROSPECTION_URL` using `http://` to a dotted host in `staging`/`production` → **fatal** (base: warning; bypass with `ALLOW_INTERNAL_HTTP=true`; a single-label service name, `localhost` or loopback is allowed)
- An effective `fail_open` degradation mode (only possible with an explicit `AUTH_STRICT_MODE=false`) → **fatal** (base: warning in production)

---

## Defaults by layer

Security-critical settings and how they behave across the stack. **Any value that contains
`changethis` refuses startup** (case-insensitive, in every field, nested value and source, and in
every environment), so a service with any setting still at its template placeholder fails closed
immediately.

**Boot-required conditions:**

- Any value that contains `changethis` → `ValueError` at startup. This covers every field, not
  only secrets; nested values (mappings, lists, JSON text, models); every source (keyword
  arguments, `.env`, the process environment, `<FIELD>_FILE`, the secrets directory, Vault) and
  code defaults; and every environment, `local` included. Derived forms such as
  `changethis_auth_user` count. The error names the field path
  (`PRIVATE_API_CONSUMERS.media-service.secret`), never the value. The primitive is
  `auth_sdk_m8.core.placeholders.find_placeholders`.
- `EVENT_SIGNING_KEY` is required when `EVENT_SIGNING_ENABLED=true` (the default); boot fails
  without it.
- `TOKEN_ISSUER` and `TOKEN_AUDIENCE` are required when `TOKEN_STRICT_VALIDATION=true` (the
  default); boot fails without them.
- `ACCESS_PUBLIC_KEY_FILE` or `JWKS_URI` is required with `RS256`/`ES256`; no implicit fallback.
- Every field meets its **validation class** (below); every secret value of a service is
  distinct from its other secrets; and plain `http://` to a dotted host needs
  `ALLOW_INTERNAL_HTTP=true`.

**Validation classes (`auth_sdk_m8.core.setting_classes`).** Every own field of `CommonSettings`,
`ConsumerAuthMixin` and `ObservabilitySettingsMixin` declares exactly one class in its annotation
(`Annotated[SecretStr, secret_transport()]`), and the class carries the check. Every string class
also refuses NUL and other control characters, and a blank optional value reads as unset.

| Class | Rule | Fields (examples) |
| --- | --- | --- |
| `secret.transport` | 32–4096 chars from `A-Z a-z 0-9 . _ ~ -`, with an upper, a lower, a digit and one of `. _ ~ -` | `ACCESS_SECRET_KEY`, `REFRESH_SECRET_KEY`(`_OLD`), `EVENT_SIGNING_KEY`, `SECRET_KEY`, `PRIVATE_API_SECRET` |
| `secret.password` | 8–1024 chars, upper, lower, digit, special; no whitespace, `$`, `#`, quotes or backslash | `DB_PASSWORD`, `REDIS_PASSWORD` |
| `secret.material` | a declared format | `SENTRY_DSN` (`http(s)://key@host/project`, now a `SecretStr`) |
| `identifier` | a pattern per kind | `PROJECT_NAME`, `STACK_NAME`, `DB_USER`, `ACCESS_KEY_ID`, `TOKEN_ISSUER`/`TOKEN_AUDIENCE` (a URL or a plain name) |
| `url` | `http`/`https`, a host, no userinfo, no fragment; plain `http` only to a single-label name, `localhost`, `*.localhost` or loopback unless `ALLOW_INTERNAL_HTTP=true` | `JWKS_URI`, `INTROSPECTION_URL`, `FRONTEND_HOST`, `BACKEND_HOST` |
| `host` | host name, `localhost` or IPv4 (optional port) | `DOMAIN`, `DB_HOST`, `REDIS_HOST`, `SMTP_HOST` |
| `path` | absolute, normalized | `ACCESS_*_KEY_FILE`, `REDIS_SSL_*` |
| `number` | explicit bounds | `ACCESS_TOKEN_EXPIRE_MINUTES` 1–1440, `REFRESH_TOKEN_EXPIRE_MINUTES` 1–525600, `JWKS_CACHE_TTL_SECONDS` 1–86400, `HSTS_MAX_AGE` 0–63072000, ports 1–65535 |
| `enum` | a closed set | `ACCESS_TOKEN_ALGORITHM` (`HS256`, `RS256`, `ES256`; never `none`), `DB_ENGINE` (`InnoDB`), `DB_CHARSET` (`utf8mb4`) |
| `text` | printable, bounded; header values header-safe | `CONTENT_SECURITY_POLICY`, `PERMISSIONS_POLICY`, `REFERRER_POLICY` |
| `structured` | a list whose entries are checked | `ALLOWED_HOSTS`, `OAUTH_ALLOWED_REDIRECT_*`, `METRICS_GROUPS` (the six group names) |
| `bool` | the type | every flag |

`secret_fields`, `secret_keys` and `passwords` stay for compatibility and equal the
classification. A subclass that adds a field declares its class the same way; a subclass secret
joins the distinctness check automatically.

**Secret files (`<FIELD>_FILE`).** Any setting `FOO` can come from a file:
`FOO_FILE=/run/secrets/foo` makes the file's contents the value of `FOO`, read like the same
text in `FOO` itself. A structured setting (a mapping, a list, a model) therefore holds JSON. A
missing file or invalid JSON refuses startup, and the error names the key, never the contents. The
key may sit in the process environment or in the `.env` file, the `.env` one first, as for
plain values. A compose stack that mounts its env file as `.env` can therefore hold it, while a
misspelt `_FILE` key in the `.env` file is still refused. A file outranks a plain value from
either; constructor arguments outrank both.

**Unknown keys (`auth_sdk_m8.core.env_keys`).** `CommonSettings` declares `extra="forbid"`, which
refuses an undeclared key in a dotenv file, the init arguments or Vault. pydantic-settings never
checks the process environment, which is how compose passes an `env_file` to a container, so a
mistyped key there used to be dropped and its setting fell back to the default. At every start
`CommonSettings` now refuses a process-environment key that is not declared and either shares the
first `_` token of a declared field (`REDIS_PASSWROD`, `DB_PASSWD`) or is within two edits of a
field, its `<FIELD>_FILE` form or a Vault key (`ACESS_SECRET_KEY`, `ENVIRONMNT`, `VAULT_ADR`). The
error names each key and the nearest setting, never a value. Always allowed:

- a declared field (any case, unless the class sets `case_sensitive`; `env_prefix` and aliases
  are honoured);
- `<FIELD>_FILE` (with `env_prefix` or an alias, `<PREFIX><FIELD>_FILE` or `<ALIAS>_FILE`:
  the `_FILE` source reads the same names), only while the class keeps the `_FILE` source. A subclass that replaces
  `settings_customise_sources` without it sets `SECRET_FILE_SOURCE = False`, and such a key is
  then refused instead of ignored;
- `SECRET_PROVIDER`, `VAULT_ADDR` and `VAULT_TOKEN`, which are classified: `SECRET_PROVIDER` is
  `env` or `vault`; `VAULT_ADDR` is a `url` (plain `http` to a dotted host needs
  `ALLOW_INTERNAL_HTTP=true` in the process environment itself, since Vault is read before the
  settings files); `VAULT_TOKEN` (or `/run/secrets/vault_token`) is a `secret.transport`. They
  are checked before Vault is contacted;
- `SESSION_MANAGER` and `EMAIL`, which desktop sessions and git set;
- the keys sentry_sdk reads itself (`SENTRY_ENVIRONMENT`, `SENTRY_RELEASE`, `SENTRY_DEBUG`,
  `SENTRY_TRACE`, `SENTRY_BAGGAGE` and the other `SENTRY_SDK_ENV_KEYS`), which share the
  `SENTRY_DSN` namespace;
- the class's `ALLOWED_ENV_KEYS`, exact keys a library or platform of the service reads in a
  settings namespace (`ALLOWED_ENV_KEYS = ("API_PORT",)` for a Kubernetes service link);
- keys under the class's `RESERVED_ENV_PREFIXES`, for test or tooling keys in a settings
  namespace (`RESERVED_ENV_PREFIXES = ("MEDIA_TEST_",)`). No field may start with one.

A key outside every namespace and more than two edits from every setting (`PATH`, `FOO=1`) is
not a typo of a setting and is ignored, as before.

**Settings audit (`auth_sdk_m8.testing.settings_audit`).** Every service runs it over its own
settings class in its test suite:

```python
from auth_sdk_m8.testing.settings_audit import assert_settings_audit


def test_settings_audit() -> None:
    # VALID_SETTINGS_KWARGS: keyword arguments that build a valid instance.
    assert_settings_audit(Settings, VALID_SETTINGS_KWARGS)
```

It fails on: a field with no class or several (`classification`); a secret-class field that is
not a `SecretStr` (`secret-type`); `secret_fields`/`secret_keys`/`passwords` that differ from the
classification (`secret-lists`); a secret visible in `repr`, `str` or a dump, raw, percent-encoded
or JSON-escaped (`redaction`); two
secrets sharing a value (`distinct`); a malicious vector of a field's class that is accepted
(`vector`); a refusal that repeats the refused value (`echo`); a process-environment key refused
or allowed against its vector (`environment`); and a field under a reserved prefix
(`reserved-prefix`). The vectors are published as `auth_sdk_m8/testing/settings_vectors.json`
(`load_settings_vectors()`): placeholder variants for every class, plus per class oversize values,
NUL/CR/LF, shell metacharacters, `file:`/`javascript:`/userinfo/fragment URLs, path traversal,
out-of-range numbers and `none`. Its `environment` section (`load_environment_vectors()`) holds
typo forms derived from the class's own fields, `_FILE`, host, Vault and residual keys.

| Setting | SDK default | `local` / dev | fa-auth-m8 `hardened_m8` | fastapi-m8 consumer | Production overlay |
| --- | --- | --- | --- | --- | --- |
| `ACCESS_TOKEN_ALGORITHM` | `RS256` | any | `RS256` | `RS256` | `RS256` |
| `TOKEN_STRICT_VALIDATION` | `true` | `true` (iss + aud enforced) | `true` | `true` | `true` |
| `TOKEN_ISSUER` | `None` | optional | set in `auth.env.example` | must match issuer | **required** (strict fatal if unset) |
| `TOKEN_AUDIENCE` | `None` | optional | set in `auth.env.example` | must match issuer | **required** (strict fatal if unset) |
| `EVENT_SIGNING_ENABLED` | `true` | `true` | `true` | inherited | `true` |
| `EVENT_SIGNING_KEY` | `None` | **required** when signing enabled; boot fails without it | `changethis` → fatal at startup | inherited | non-placeholder required |
| `ENVIRONMENT` | `local` | `local` | `local` | `local` | `production` (overlay) |
| `STRICT_PRODUCTION_MODE` | `false` | `false` | `false` | `false` | `true` (overlay) |
| `ALLOWED_HOSTS` | `None` | no host check | `None` — Traefik host rules are primary in this stack | `None` | **required**; fatal if unset in production |
| `ALLOWED_ORIGINS` | `["http://localhost:8080"]` | any | localhost allowed | localhost allowed | no `localhost` (prod fatal) |
| `SET_DOCS` / `SET_OPEN_API` | `true` | on | on | on | **off** (gated in production) |
| `SERVE_DOCS_IN_PRODUCTION` | `false` | N/A | N/A | N/A | explicit opt-in to publish docs in prod |
| `HSTS_ENABLED` | `false` | never (local-blocked) | never | never | **opt-in only** (`HSTS_ENABLED=true`); never automatic |
| `CONTENT_SECURITY_POLICY_ENABLED` | `false` | never (local-blocked) | never | never | **opt-in only**; never automatic |
| `SESSION_COOKIE_SECURE` | `false` | `false` | `false` | N/A | `true` (overlay) |
| `ALLOW_INTERNAL_HTTP` | `false` | no check in `local` | Docker-network-only (single trusted host) | Docker-network-only | `false` with single-label service names (SV-Q5); `true` only for plain `http` to a dotted host on a single trusted Docker host |
| `AUTH_STRICT_MODE` | unset → follows the production gate | `false` | `false` | `false` | `true` when unset (production gate); an explicit `false` warns, and is fatal under strict, while a control is `fail_open` |

> **HSTS and CSP are never inferred from the production flag.** Both are browser-persisted and
> hard to reverse; enabling either on a plain-HTTP or localhost stack breaks the browser for that
> host. Set `HSTS_ENABLED=true` / `CONTENT_SECURITY_POLICY_ENABLED=true` only when the stack is
> behind a TLS-terminating proxy in a non-local environment. The production overlay documents these
> as opt-in only.

**fa-auth-m8 compose examples — dev vs production-capable:**

| Example | Purpose |
| --- | --- |
| `quickstart_m8` | **Dev-only** — SQLite, no Redis, HS256 out of the box |
| `postgres_m8` | **Dev-only** — PostgreSQL, stateful tokens, no hardening layer |
| `rs256_m8` | **Dev-only** — RS256 key-pair demo, single service |
| `metrics_m8` | **Dev-only** — Prometheus + Grafana observability |
| `vault_dev_m8` | **Dev-only** — HashiCorp Vault in dev mode (root token); never point a production app at it |
| `hardened_m8` | Dev + production-capable via `docker-compose.production.yml` overlay |

---

## Token modes

Set `TOKEN_MODE` to control session strategy. Both auth service and consumers must agree.

| `TOKEN_MODE` | Access tokens | Refresh tokens | Redis required (issuer) | Redis required (consumer) |
| --- | --- | --- | --- | --- |
| `stateless` | pure JWT, no revocation | pure JWT | no | no |
| `hybrid` | pure JWT | JTI tracked in Redis | yes | no |
| `stateful` | JTI blacklisted in Redis | JTI tracked in Redis | yes | no — use HTTP introspection |

`requires_redis` returns `True` only for `AUTH_SERVICE_ROLE=issuer` with `TOKEN_MODE` ≠ `stateless`.
Consumer services never hold Redis credentials — they call `POST /private/v1/jti-status` on the
auth service instead (see [fa-auth-m8](https://github.com/mano8/fa-auth-m8) for the reference
`RemoteRevocationClient`).

---

## Refresh key rotation

`REFRESH_SECRET_KEY_OLD` provides a zero-downtime rotation window for the refresh token signing key. When set, any refresh token that fails validation against the current `REFRESH_SECRET_KEY` is automatically retried against the old key. A `WARNING` is logged each time the old key is used so you can track when all legacy tokens have expired.

**Rotation procedure:**

1. Generate a new key and set it as `REFRESH_SECRET_KEY`.
2. Move the previous key to `REFRESH_SECRET_KEY_OLD`.
3. Deploy — old-key tokens validate via fallback; new tokens are signed with the new key.
4. Once all refresh tokens issued before the rotation have expired (after `REFRESH_TOKEN_EXPIRE_MINUTES`), remove `REFRESH_SECRET_KEY_OLD` and redeploy.

> **Note:** Expired tokens are never retried against the old key — expiry is independent of the signing key.

> **Known limitation:** both keys must meet `secret.transport` (32–4096 characters from `A-Z a-z 0-9 . _ ~ -` with an upper, a lower, a digit and one of `. _ ~ -`). A refresh key from before `3.5.0` that does not meet it must be replaced and cannot be kept as `REFRESH_SECRET_KEY_OLD`, so the refresh tokens it signed stop working once.

```ini
REFRESH_SECRET_KEY=new-strong-secret
REFRESH_SECRET_KEY_OLD=previous-strong-secret
```

---

## Redis TLS

Set `REDIS_SSL=true` to enable TLS on the `ConnectionPool` when Redis is reached over a network boundary in staging/production. Defaults to `false` for plain-TCP local/dev stacks.

| Setting | Required | Description |
| --- | --- | --- |
| `REDIS_SSL` | no | `true` to enable TLS (default `false`) |
| `REDIS_SSL_CA` | when `REDIS_SSL=true` | Path to CA certificate — required to verify the Redis server cert |
| `REDIS_SSL_CERT` | no | Path to client certificate for mTLS — must be set together with `REDIS_SSL_KEY` |
| `REDIS_SSL_KEY` | no | Path to client private key for mTLS — must be set together with `REDIS_SSL_CERT` |

`REDIS_SSL_CERT` and `REDIS_SSL_KEY` follow an XOR rule: both must be set or both unset. All path fields are validated at startup — a missing file aborts startup immediately.

```ini
# TLS only (server cert verification)
REDIS_SSL=true
REDIS_SSL_CA=/opt/certs/ca.crt

# mTLS (mutual TLS — client cert + key)
REDIS_SSL=true
REDIS_SSL_CA=/opt/certs/ca.crt
REDIS_SSL_CERT=/opt/certs/client.crt
REDIS_SSL_KEY=/opt/certs/client.key
```

---

## Chrome extension / native-app OAuth support

`CommonSettings` provides three settings for deploying `fa-auth-m8` as a backend
for Chrome extensions or native-app OAuth clients.

| Setting | Default | Purpose |
| --- | --- | --- |
| `OAUTH_ALLOWED_REDIRECT_SCHEMES` | `["chrome-extension://"]` | URI schemes accepted as `redirect_target` at the login-URL endpoint. `http://` and `https://` are always hard-rejected regardless of this list. |
| `OAUTH_ALLOWED_REDIRECT_PREFIXES` | `[]` | Optional full-URI allowlist for operator-controlled extension binding. Empty = open public-client model (any extension with the correct scheme). |
| `CORS_ALLOWED_ORIGIN_SCHEMES` | `[]` | URI scheme prefixes allowed as `Origin` in CORS preflight requests. Required for Chrome extension `fetch()` calls. |
| `ALLOWED_HOSTS` | `None` | Comma-separated list of accepted `Host` header values for Starlette `TrustedHostMiddleware`. `None` disables host-header checking. Checked at startup by `check_config_health`: missing in production or under `STRICT_PRODUCTION_MODE`, or containing `'*'` under strict → fatal. |
| `ALLOW_INTERNAL_HTTP` | `False` | Break-glass opt-in for plain `http://`. At settings time it admits plain `http://` to a **dotted** host on any `url`-class field (a single-label service name, `localhost`, `*.localhost` or loopback needs no opt-in). In staging/production it also allows `JWKS_URI` and `INTROSPECTION_URL` over `http://` to a dotted host; without it those produce a warning, fatal in strict mode. The JWKS resolver built by `build_access_validator` follows the same rule (`config_health.internal_http_allowed`). While it is `true`, `check_config_health` logs a warning at every start. |

Both settings accept comma-separated strings from env vars:

```ini
# Accept any chrome-extension:// redirect (open public-client model)
OAUTH_ALLOWED_REDIRECT_SCHEMES=chrome-extension://

# Optional: restrict to specific extension IDs
OAUTH_ALLOWED_REDIRECT_PREFIXES=chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/

# Enable CORS for extension fetch() calls
CORS_ALLOWED_ORIGIN_SCHEMES=chrome-extension://
```

`CORS_ALLOWED_ORIGIN_SCHEMES` is consumed by `fa-auth-m8`'s `CORSMiddleware`
setup (`_build_cors_origin_regex`). Chrome extension IDs are constrained to
exactly 32 lowercase letters; the middleware rejects any origin that does not
match. Only `chrome-extension://` is a supported scheme value — other
schemes require custom CORS validation.

`EXTENSION_ID` (present in versions ≤ 0.6.12) has been removed. `fa-auth-m8`
is a generic auth provider; it must not require per-client backend configuration.

---

## Auth degradation policy

When Redis is unavailable, each security control can independently `fail_open` (allow the request through) or `fail_closed` (return HTTP 503). Set these in `CommonSettings` or your `.env`:

| Setting | Default | Controls |
| --- | --- | --- |
| `AUTH_STRICT_MODE` | unset: `ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE` | When `true`, overrides all per-control modes to `fail_closed` |
| `REFRESH_VALIDATION_FAILURE_MODE` | `fail_closed` | Refresh token allowlist check |
| `SESSION_WRITE_FAILURE_MODE` | `fail_closed` | Session write on login / logout revocation |
| `RATE_LIMIT_FAILURE_MODE` | `fail_open` | Refresh rate limiter |
| `ACCESS_REVOCATION_FAILURE_MODE` | `fail_closed` | Access token JTI blacklist check |

> **Security note:** `ACCESS_REVOCATION_FAILURE_MODE` defaults to `fail_closed` — any outage (auth service, Redis, network) that prevents verifying token revocation returns HTTP 503 rather than accepting a potentially-revoked token. Availability-first stacks can set `ACCESS_REVOCATION_FAILURE_MODE=fail_open` to preserve service availability during outages. High-security stacks can set `AUTH_STRICT_MODE=true` to force all controls closed regardless of individual settings.

> **Production default (3.5.0):** when `AUTH_STRICT_MODE` is not set, it follows the production gate, `ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE`, so production fails closed on every control. Set `AUTH_STRICT_MODE=false` explicitly to tune per control. `check_config_health` then reports any control left `fail_open`, `RATE_LIMIT_FAILURE_MODE` included: a warning in production, fatal under `STRICT_PRODUCTION_MODE`.

```ini
# Harden everything — any Redis outage blocks the request
AUTH_STRICT_MODE=true

# Availability-first: allow requests when revocation check unavailable
ACCESS_REVOCATION_FAILURE_MODE=fail_open

# Or tune per-control (AUTH_STRICT_MODE must be false; in production set it
# explicitly, since unset follows the production gate)
RATE_LIMIT_FAILURE_MODE=fail_closed
```

Resolve the effective mode programmatically:

```python
mode = settings.effective_failure_mode("rate_limit")  # "fail_open" | "fail_closed"
```

`effective_failure_mode` accepts: `"refresh_validation"`, `"session_write"`, `"rate_limit"`, `"access_revocation"`.

---

## Rate limiting

`LoginRateLimiter` and `RefreshRateLimiter` limits are configurable via `CommonSettings`. Defaults represent the recommended security posture; a startup warning is logged when the effective rate exceeds the per-control threshold.

| Setting | Default | Bounds | Threshold warning |
| --- | --- | --- | --- |
| `LOGIN_RATE_LIMIT_REQUESTS` | `5` | 1–1000 | > 5 req/min combined |
| `LOGIN_RATE_LIMIT_WINDOW_MINUTES` | `15` | 1–1440 | — |
| `REFRESH_RATE_LIMIT_REQUESTS` | `10` | 1–1000 | > 20 req/min combined |
| `REFRESH_RATE_LIMIT_WINDOW_MINUTES` | `5` | 1–1440 | — |

```ini
# Tighten for high-value deployments
LOGIN_RATE_LIMIT_REQUESTS=3
LOGIN_RATE_LIMIT_WINDOW_MINUTES=30
REFRESH_RATE_LIMIT_REQUESTS=5
REFRESH_RATE_LIMIT_WINDOW_MINUTES=10
```

The refresh vars are unused in `TOKEN_MODE=stateless` (no refresh tokens are issued). `_check_rate_limit_config()` in `config_health.py` skips the refresh check automatically in that mode.

---

## Issuer / audience enforcement

Set these in both the auth service and consumers to prevent token reuse across services:

```ini
TOKEN_ISSUER=https://auth.example.com
TOKEN_AUDIENCE=https://api.example.com
```

**Since 1.0.0 strict binding is on by default** (`TOKEN_STRICT_VALIDATION=true`):
`build_access_validator` enforces `iss` **and** `aud`, and `CommonSettings` **requires both
`TOKEN_ISSUER` and `TOKEN_AUDIENCE`** at startup — a service without them fails closed at boot.
Tokens with a wrong or missing `iss`/`aud` are rejected.

Single-service or dev deployments that genuinely have no cross-service boundary opt out with
`TOKEN_STRICT_VALIDATION=false`, which restores the permissive profile (claims enforced only when
`TOKEN_ISSUER` / `TOKEN_AUDIENCE` are set).

---

## Refresh token rotation

`RefreshTokenPolicy` enforces one-time use and atomic JTI rotation. A reused token is rejected
immediately — treat that as a compromise signal.

```python
from auth_sdk_m8.security import RefreshTokenPolicy
import uuid

policy = RefreshTokenPolicy(secrets=refresh_secrets, store=my_refresh_store)

# On each /refresh request:
user_id, old_jti = await policy.validate_and_rotate(
    token=refresh_token,
    new_jti=str(uuid.uuid4()),
    ttl_seconds=86_400,
)
# Issue a new token pair for user_id. old_jti is now revoked.

# On logout:
await policy.revoke(jti)
```

Implement `RefreshTokenStore` against any backend:

```python
class RedisRefreshStore:
    def __init__(self, redis):
        self._r = redis

    async def is_valid(self, jti: str) -> bool:
        return bool(await self._r.exists(f"rt:{jti}"))

    async def rotate(self, old_jti: str, new_jti: str, ttl_seconds: int) -> None:
        pipe = self._r.pipeline()
        pipe.delete(f"rt:{old_jti}")
        pipe.setex(f"rt:{new_jti}", ttl_seconds, "1")
        await pipe.execute()

    async def revoke(self, jti: str) -> None:
        await self._r.delete(f"rt:{jti}")
```

---

## Observability hooks

Attach logging, metrics, or tracing to token validation events via `ValidationHooks`:

```python
import logging
from auth_sdk_m8.security import ValidationHooks, build_access_validator


class LogHooks:
    def on_success(self, *, jti: str, sub: str, token_type: str) -> None:
        logging.info("token_ok type=%s sub=%s", token_type, sub)

    def on_failure(self, *, reason: str, token_type: str) -> None:
        logging.warning("token_fail type=%s reason=%s", token_type, reason)


validator = build_access_validator(settings, hooks=LogHooks())
```

Failure reasons: `"expired"`, `"invalid"`, `"wrong_type"`, `"invalid_payload"`, `"revoked"`, `"reused"`.

---

## Prometheus metrics

Requires `pip install "auth-sdk-m8[observability]"`.

```python
# main.py
from auth_sdk_m8.observability import metrics as _metrics
from auth_sdk_m8.observability.middleware import MetricsMiddleware
from auth_sdk_m8.observability.settings import ObservabilitySettingsMixin
from fastapi import FastAPI, Response


class Settings(ObservabilitySettingsMixin, CommonSettings): ...


_metrics.setup(
    enabled=settings.METRICS_ENABLED,
    groups_str=settings.METRICS_GROUPS,
    api_prefix=settings.API_PREFIX,
)

app = FastAPI(...)
if settings.METRICS_ENABLED:
    app.add_middleware(MetricsMiddleware)

    @app.get(f"{settings.API_PREFIX}/metrics", include_in_schema=False)
    def metrics_endpoint() -> Response:
        content, content_type = _metrics.render()
        return Response(content=content, media_type=content_type)
```

```ini
METRICS_ENABLED=true
METRICS_GROUPS=all   # or: traffic,performance,reliability,health,auth
```

| Group | Metrics |
| --- | --- |
| `traffic` | `http_requests_total` (method, endpoint, status_code) |
| `performance` | `http_request_duration_seconds` histogram (method, endpoint) |
| `reliability` | `http_errors_total` (method, endpoint, status_class) |
| `health` | `http_status_total` by exact status code |
| `auth` | `auth_login_attempts_total` (result: success\|wrong_credentials\|inactive_user\|rate_limited), `auth_token_refresh_total` (result: success\|invalid\|revoked\|rate_limited), `auth_logout_total`, `auth_token_validation_failures_total` (reason: invalid\|revoked\|inactive), `auth_oauth_attempts_total` (provider: a configured provider id, result: success\|failed\|refused_*), `auth_code_exchange_total` (result: success\|expired_or_invalid\|pkce_failed\|redis_unavailable), `auth_revocation_failure_total` (operation: access_blacklist\|refresh_allowlist\|db_session), `auth_degraded_decision_total` (control, mode, reason), `auth_redis_circuit_breaker_open` (gauge: 0=closed 1=open), `auth_degradation_mode_active` (gauge per control+mode), `auth_session_integrity_denial_total` (trigger: reuse_detected), `auth_api_key_validations_total` (result: success\|invalid\|revoked\|expired), `auth_api_key_rate_limit_checks_total` (result: allowed\|blocked), `auth_api_key_rate_limit_hits_total` (period: minute\|hour\|day\|month), `auth_api_key_lifecycle_total` (action: created\|revoked), `auth_api_key_flush_duration_seconds` (histogram) |

> Metric names are prefixed with the normalised `API_PREFIX` passed to `metrics.setup()` (e.g. `/user` → `user_auth_login_attempts_total`), so each service's metrics never collide.

---

## Auth event stream (SSE bridge)

**The chosen transport for auth-state events in the m8 fleet** is an authenticated
Server-Sent Events stream on fa-auth's private API.

Install the `events` extra:

```bash
pip install "auth-sdk-m8[events]"
```

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI
from auth_sdk_m8.events import AuthEventStreamClient, AuthStreamEvent, derive_stream_url
from auth_sdk_m8.security import static_internal_auth

client = AuthEventStreamClient(
    stream_url=derive_stream_url(
        settings.INTROSPECTION_URL
    ),  # e.g. http://fa-auth:8000/private/v1/events/stream
    auth_provider=static_internal_auth(  # per-consumer X-Internal-Client + X-Internal-Token
        settings.PRIVATE_API_SECRET.get_secret_value(),
        client_id=settings.INTERNAL_CLIENT_ID,
    ),
    signing_key=settings.EVENT_SIGNING_KEY.get_secret_value(),
    on_event=handle_auth_event,
    on_gap=flush_local_caches,
)


async def handle_auth_event(event: AuthStreamEvent) -> None:
    if event.event_type == "session-revoked":
        await cache.evict(event.payload.get("jti"))
    elif event.event_type == "user-deleted":
        await cache.evict_user(event.payload.get("user_id"))


async def flush_local_caches() -> None:
    """Called when a resume gap is unresumable — flush all cached state."""
    await cache.flush_all()


@asynccontextmanager
async def lifespan(app: FastAPI):
    client.start()
    yield
    await client.stop()
```

The client:

- Authenticates each connection via a required **internal-auth provider** (`auth_provider`, see
  below) — per-consumer `X-Internal-Client` + `X-Internal-Token`, or a short-TTL `Authorization:
  Bearer` service token. The legacy single shared `X-Internal-Token` path has been retired.
- Verifies every `data` frame with HMAC-SHA256 (`EVENT_SIGNING_KEY`); forged/unsigned events are dropped.
- Reconnects automatically with jittered exponential back-off; sends `Last-Event-ID` for resume.
- Calls `on_gap()` when the server signals an unresumable gap (epoch change or buffer eviction) —
  the caller **must** flush all locally cached validation state.
- Push is a **best-effort accelerator**: the JTI blacklist behind `POST /private/v1/jti-status`
  remains the revocation authority. A missed event is safe (just slower to converge).

`derive_stream_url(introspection_url)` strips `/jti-status` from `INTROSPECTION_URL` and appends
`/events/stream`.

### Per-consumer / service-token auth for the stream (Phase 9.1)

The issuer runs a `PRIVATE_API_CONSUMERS` registry, so every caller must present its own
credential — the legacy single shared `X-Internal-Token` (no consumer id) has been **retired**. The
`auth_provider` is required and is the only authentication path:

```python
from auth_sdk_m8.security import static_internal_auth  # bootstrap shape

client = AuthEventStreamClient(
    stream_url=derive_stream_url(settings.INTROSPECTION_URL),
    signing_key=settings.EVENT_SIGNING_KEY.get_secret_value(),
    on_event=handle_auth_event,
    on_gap=flush_local_caches,
    # bootstrap: X-Internal-Client + X-Internal-Token
    auth_provider=static_internal_auth(
        settings.PRIVATE_API_SECRET.get_secret_value(),
        client_id="media-worker",
    ),
)
```

An `auth_provider` is any object satisfying
[`InternalAuthProvider`](auth_sdk_m8/security/internal_auth.py)
(`headers()` / `invalidate()` / `close()`):

- `static_internal_auth(secret, client_id=...)` → **bootstrap** `X-Internal-Client` +
  `X-Internal-Token` (`client_id` is required).
- A **dynamic** provider (e.g. `fastapi-m8`'s service-token exchanger) returns
  `Authorization: Bearer <short-TTL token>` and re-mints on demand.

`headers()` is called **once per connection attempt**, so a dynamic provider refreshes its credential
on every reconnect; a `401` on connect calls `invalidate()` so the next reconnect mints a fresh one.
The client **takes ownership** of the provider and `close()`s it on `stop()`.

---

## Package layout

```text
auth_sdk_m8/
├── schemas/
│   ├── auth.py          # TokenUserData, TokenAccessData, TokenSecret, ASYMMETRIC_ALGORITHMS
│   ├── base.py          # AuthProviderType, RoleType, Period, response models
│   ├── shared.py        # ValidationConstants (regex patterns)
│   ├── meta.py          # ServiceMeta, ServiceContract (pure Pydantic, no FastAPI)
│   ├── user.py          # UserModel, SessionModel
│   └── user_events.py   # UserDeletedEvent, SessionRevokedEvent
├── issuer/              # issuer /meta client + compatibility verdict (pip install "auth-sdk-m8[issuer]")
│   ├── compatibility.py # evaluate_issuer_compatibility, IssuerCompatibility, verdict codes
│   └── meta_client.py   # derive_issuer_meta_url, parse_issuer_meta, fetch_issuer_meta
├── events/              # fa-auth SSE bridge client (pip install "auth-sdk-m8[events]")
│   ├── stream_client.py # AuthEventStreamClient, AuthStreamEvent, derive_stream_url
│   └── _signing.py      # canonical-JSON HMAC-SHA256 sign/verify for stream events
├── core/
│   ├── config.py        # CommonSettings, SecretProvider (re-exports check_config_health)
│   ├── config_health.py # check_config_health — startup validation checks
│   ├── consumer.py      # ConsumerAuthMixin — consumer introspection settings
│   ├── exceptions.py    # InvalidToken, ConfigurationError
│   ├── placeholders.py  # find_placeholders — the `changethis` rule (SV-D1)
│   ├── setting_classes.py # validation classes per settings field (SV-D2)
│   └── security.py      # ComSecurityHelper (legacy: PKCE, token hashing)
├── security/
│   ├── factory.py            # build_access_validator() — settings-driven factory
│   ├── guards.py             # make_internal_token_authorizer, make_scrape_credential_guard, make_consumer_authorizer
│   ├── consumer_auth.py      # ConsumerScope, ConsumerCredential, ConsumerCredentialRegistry (Phase 9.1, verify)
│   ├── internal_auth.py      # InternalAuthProvider, StaticInternalAuth, static_internal_auth (Phase 9.1, emit)
│   ├── headers.py            # add_security_headers_middleware, build_security_headers
│   ├── blacklist.py          # AccessTokenBlacklist — Redis JTI revocation check
│   ├── jwks_resolver.py      # JwksKeyResolver — JWKS endpoint with TTL cache
│   ├── token_validator.py    # TokenValidator — stateless JWT validation
│   ├── token_policy.py       # TokenPolicy — stateful validation with revocation store
│   ├── refresh_token_policy.py  # RefreshTokenPolicy — one-time-use rotation
│   ├── refresh_token_store.py   # RefreshTokenStore protocol
│   ├── session_store.py      # SessionStore protocol
│   ├── key_resolver.py       # KeyResolver protocol
│   ├── hooks.py              # ValidationHooks protocol
│   └── validation.py         # TokenValidationConfig
├── observability/
│   ├── metrics.py        # setup(), get(), render()
│   ├── middleware.py     # MetricsMiddleware
│   └── settings.py       # ObservabilitySettingsMixin
├── controllers/
│   ├── base.py           # BaseController: exception → JSONResponse
│   └── meta.py           # mount_service_meta — /meta + /ping routes
├── models/
│   └── shared.py         # TimestampMixin, Message, Token, TokenPayload
└── utils/
    ├── email.py          # normalize_email
    ├── errors_parser.py  # parse_integrity_error (MySQL + PostgreSQL), parse_pydantic_errors
    └── paths.py          # find_dotenv
```

---

## Architecture note

This SDK is intentionally thin — no business logic, only schemas, validation helpers, and base
classes. JWTs are validated locally (no network call per request). `auth_user_service` is the
sole token **issuer**; this SDK provides the tools to **read** and **rotate** them.

For multi-team or multi-service deployments use **RS256** with JWKS: consumers only need the
JWKS URI, never the signing key.
