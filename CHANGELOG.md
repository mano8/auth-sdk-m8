# Changelog

All notable changes to `auth-sdk-m8` are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) · Versioning: [SemVer](https://semver.org/).

> `3.1.1` and `3.1.2` (below) are reconstructed from Git history under
> `A32-changelog-version-parity` — both were tagged and released with no
> changelog entry; nothing here was invented past what the commits record.

---

## [Unreleased]

### Security

- **`SQLALCHEMY_DATABASE_URI` no longer shows `DB_PASSWORD`** (#173). It was a
  `computed_field`, so the `repr()`, the `str()`, `model_dump()` and
  `model_dump_json()` of every settings class carried the database password,
  percent-encoded in the URI, while `DB_PASSWORD` itself showed `**********`.
  Present since `0.1.0`. It is now a plain property:
  `settings.SQLALCHEMY_DATABASE_URI` returns the same `str`, but it is no
  longer a key of `model_dump()`; code that read it from a dump reads the
  attribute. A service that printed or logged its settings, or whose error
  tracker captured them, exposed the password: rotate `DB_PASSWORD` where that
  output was kept.
- **The settings audit finds an encoded secret** (#173). The `redaction` check
  of `audit_instance` searched the rendered output for the raw value only, so
  it missed the URI above (`!` becomes `%21`). It now also looks for the
  percent-encoded (`quote`, `quote_plus`) and JSON-escaped forms, so a class
  that rebuilds a secret into another rendered string fails the audit.

## [3.6.2] - 2027-01-01

Patch release with two fixes to the `<FIELD>_FILE` convention, found while
preparing `fa-auth-m8` `2.6.0`. A structured setting could not be read from a
file, and a `<FIELD>_FILE` key in a `.env` file refused startup. No rule is
stricter and the API is unchanged. Consumers pick it up through `fastapi-m8`
`4.9.1`.

### Changed

- Runtime constraints (`constraints.txt`): `httpx` 0.28.1 → 0.29.0 (#165).
  The `httpx>=0.28.1` floor of the `events`, `issuer` and `all` extras is
  unchanged.
- Dev and CI constraints (`constraints-all.txt`): `httpx` 0.28.1 → 0.29.0
  (#165), `hypothesis` 6.165.0 → 6.179.0 (#167).
- CI: `codecov/codecov-action` 7.1.1 → 7.2.0 (#164), `anchore/sbom-action`
  0.24.3 → 0.24.4 (#166).

### Fixed

- **A structured setting can come from `<FIELD>_FILE`** (#162). The `_FILE`
  source passed the file's text, so a mapping, list or model setting, such as
  the issuer's `PRIVATE_API_CONSUMERS`, failed validation (`Input should be a
  valid dictionary`). The contents are now read like the same text in
  `<FIELD>`, through the source's `prepare_field_value`. A structured setting
  holds JSON, and `NoDecode` and union fields behave as in the environment:
  `ALLOWED_HOSTS` keeps its comma form. Invalid JSON refuses startup with
  `<FIELD>_FILE does not hold valid JSON for the structured setting <FIELD>.`
  The error carries no cause, so the contents never reach a traceback.
- **A `<FIELD>_FILE` key may sit in the `.env` file** (#162). The `_FILE`
  source read the process environment only, and the dotenv source returned
  the key as an extra input, which `extra="forbid"` refuses (`Extra inputs are
  not permitted`). A compose stack that passes its env file with `env_file:`
  and also mounts it as `.env` holds every key in both places, so any `_FILE`
  key stopped it. The `_FILE` forms of the declared names are now taken out
  of the dotenv source and read by the `_FILE` source. The `.env` one comes
  first, as for plain values. These are unchanged:
  - a misspelt `_FILE` key in the `.env` file is still refused;
  - a field whose own name ends in `_FILE` keeps its value;
  - a class without the `_FILE` source (`SECRET_FILE_SOURCE = False`) still
    refuses such keys.

### Documentation

- README: a *Secret files* paragraph covers the `<FIELD>_FILE` convention,
  JSON for structured settings, the `.env` placement and the precedence.

## [3.6.1] - 2026-12-22

Patch release with six fixes from a review of `3.5.0` and `3.6.0`. One rule is
stricter: a plain `http://` URL with a non-ASCII host now needs `https` or
`ALLOW_INTERNAL_HTTP` (*Security*). One rule is looser, as `3.5.0` documented:
a service whose plain-`http` URLs all use a single-label service name,
`localhost` or loopback no longer needs `ALLOW_INTERNAL_HTTP=true`. The API
gains one opt-in class attribute, `ALLOWED_ENV_KEYS`. Consumers pick it up
through `fastapi-m8` `4.9.0`.

### Fixed

- **`ALLOW_INTERNAL_HTTP` matters only for a dotted host, at runtime too**
  (settings validation `SV-Q5`). The `3.5.0` settings classes let plain
  `http://` reach a single-label service name, `localhost` or loopback with no
  opt-in, as its operator note says. But `build_access_validator` and
  `check_config_health` still used the environment-only rule: in `staging` or
  `production`, a `JWKS_URI` such as `http://auth_user_service:8000/...` made
  startup fail without `ALLOW_INTERNAL_HTTP=true`, and config health warned
  (fatal under `STRICT_PRODUCTION_MODE`). `internal_http_allowed` takes an
  optional `url`; the JWKS resolver factory and the internal-URL check pass
  it, so one rule applies everywhere.
- **sentry_sdk's own environment keys no longer refuse startup.** `SENTRY_DSN`
  claims the `SENTRY` namespace, so the unknown-key check refused the keys
  sentry_sdk reads itself, such as `SENTRY_ENVIRONMENT` or `SENTRY_RELEASE`.
  `auth_sdk_m8.core.config.SENTRY_SDK_ENV_KEYS` lists the keys sentry-sdk 3.x
  reads; they are allowed by exact name, and a typo of one is still refused.
  A settings class can list exact third-party keys of its own in the new
  `ALLOWED_ENV_KEYS` class attribute, for example a Kubernetes service link
  that falls in a settings namespace.
- **`<NAME>_FILE` is read for the names a field is read from.** Under
  `env_prefix` or a validation alias, the unknown-key check allowed
  `<PREFIX><FIELD>_FILE` and `<ALIAS>_FILE`, but the `_FILE` source read the
  bare `<FIELD>_FILE`: the allowed key was silently ignored and the
  unprefixed one was read. Both now use the same names, and the error for a
  missing file names its own key. A class without `env_prefix` or aliases
  reads the same keys as before.
- **`fetch_issuer_meta` is bounded in wall-clock time.** httpx applies
  `timeout` to each network operation, so a `/meta` body sent one byte at a
  time never tripped it: `timeout=1.0` took 3.6 s against a test server, and
  up to the 64 KiB cap one attempt could last hours. The request and the
  capped read now share one `timeout` deadline; expiry is a retryable
  `issuer-unreachable`. The response is still closed, under a short shielded
  grace period. The `issuer` and `all` extras now declare `anyio`, which
  httpx already installs.
- **A deeply nested `/meta` body is `issuer-meta-invalid`.** On Python 3.12
  and 3.13, a body nested 60000 deep, under the byte cap, made `json.loads`
  raise `RecursionError` out of `parse_issuer_meta` and `fetch_issuer_meta`
  instead of returning an `IssuerFetchError`. It is now
  `issuer-meta-invalid`, not retryable.

### Security

- **A non-ASCII host never counts as a plain-http service name.**
  `is_plain_http_host` treated a host with no ASCII dot as a single-label
  service name, but IDNA clients map U+3002, U+FF0E and U+FF61 to `.`:
  `http://auth。example。com` passed without `ALLOW_INTERNAL_HTTP` while httpx
  connected to `auth.example.com` over plain `http`. A non-ASCII host now
  needs `https` or the opt-in; write an IDN host in punycode. Only
  operator-written settings values reach this rule.

### Known limitations

- **`REFRESH_SECRET_KEY_OLD` must meet `secret.transport`, like
  `REFRESH_SECRET_KEY`.** Since `3.5.0`, a refresh key outside the class
  (32–4096 characters from `A-Z a-z 0-9 . _ ~ -` with an upper, a lower, a
  digit and one of `. _ ~ -`) is refused in either field. A service whose
  refresh key predates `3.5.0` and does not meet the class must replace it
  and cannot keep it as the old key, so its existing refresh tokens stop
  working once: users sign in again. The SDK keeps no legacy key format.

## [3.6.0] - 2026-12-21

Minor release with one fail-closed change: an empty `ALLOWED_HOSTS` refuses
startup under `ENVIRONMENT=production`, not only under
`STRICT_PRODUCTION_MODE`. The API is unchanged. Check that every production
service sets `ALLOWED_HOSTS` before moving its floor to `3.6.0`. Consumers pick
it up through `fastapi-m8` `4.9.0`, which ships `3.5.0` and `3.6.0` together.

### Security

- **Operator action required: an empty `ALLOWED_HOSTS` refuses startup in
  production** (red-team `R10`). `check_config_health` reported it as a
  warning under `ENVIRONMENT=production` and as fatal only under
  `STRICT_PRODUCTION_MODE`, so a production service could start with no
  `Host` header validation. It is now fatal in production too. Set
  `ALLOWED_HOSTS` to the host names the service answers, for example
  `api.example.com,auth_user_service`. `local`, `development` and `staging`
  without `STRICT_PRODUCTION_MODE` are unchanged.

## [3.5.0] - 2026-12-21

Minor release: every SDK setting has a validation class, the `changethis`
placeholder and mistyped environment keys refuse startup, `AUTH_STRICT_MODE`
follows the production gate, and a new `issuer` extra adds the issuer
compatibility verdict and `/meta` client. The API is additive, but a
deployment that starts on `3.4.1` can refuse to start on `3.5.0`: work through
*Operator action before upgrading* first. Consumers pick it up through
`fastapi-m8` `4.9.0`.

### Operator action before upgrading

Check each item against every env file and secret source of a service before
moving its floor to `3.5.0`. *Security* and *Changed* below give the full
rules.

1. **Remove every `changethis` placeholder**, derived forms included
   (`DB_USER=changethis_user`), from every setting, in every environment.
2. **Make every secret meet its class.** The signing keys, `SECRET_KEY` and
   `PRIVATE_API_SECRET` are 32–4096 characters from `A-Z a-z 0-9 . _ ~ -`
   with an upper, a lower, a digit and one of `. _ ~ -`. `DB_PASSWORD` and
   `REDIS_PASSWORD` hold no whitespace, `$`, `#`, quotes or backslash. Every
   secret of a service is distinct from the others.
3. **Set `ALLOW_INTERNAL_HTTP=true`** where `JWKS_URI`, `INTROSPECTION_URL`,
   `FRONTEND_HOST`, `BACKEND_HOST` or `VAULT_ADDR` uses plain `http://` to a
   dotted host, or move it to `https`. A single-label service name,
   `localhost` and loopback need nothing.
4. **Rename or remove undeclared environment keys** in a setting's namespace
   or within two edits of a setting (`DB_PASSWD`, `ACESS_SECRET_KEY`). A test
   suite declares its own prefixes in `RESERVED_ENV_PREFIXES`.
5. **With Vault:** `SECRET_PROVIDER` is `env` or `vault`, and `VAULT_TOKEN`
   has the transport form above. A legacy `s.` token or a dev-mode `root`
   token is refused.
6. **In production or under `STRICT_PRODUCTION_MODE`, `AUTH_STRICT_MODE` now
   defaults to `true`:** a Redis outage answers 503 on rate-limited routes.
   To keep per-control modes, set `AUTH_STRICT_MODE=false`; a control then
   left `fail_open` is fatal under `STRICT_PRODUCTION_MODE` and a warning in
   production. Under `STRICT_PRODUCTION_MODE`, a `*` in `FRONTEND_HOST` is
   fatal.
7. **Code changes:** read `SENTRY_DSN` with `.get_secret_value()`; pass
   `allow_insecure=True` to a `JwksKeyResolver` built directly with an
   `http://` URI; a subclass that replaces `settings_customise_sources`
   without the `_FILE` source sets `SECRET_FILE_SOURCE = False`.

### Added

- **Validation classes for settings fields (`auth_sdk_m8.core.setting_classes`,
  settings validation `SV-D2`).** A field declares exactly one class in its
  annotation, for example `Annotated[SecretStr, secret_transport()]`, and the
  class carries its check: `secret.transport`, `secret.password`,
  `secret.material`, `identifier`, `url`, `host`, `path`, `number`, `enum`,
  `text`, `structured` and `bool`. Every string class refuses NUL and other
  control characters; a blank optional value reads as unset. Lookups:
  `setting_class_of`, `setting_classes_of`, `fields_of_class`; the plain-http
  host rule: `is_plain_http_host`, `url_needs_internal_http`. Every own field
  of `CommonSettings`, `ConsumerAuthMixin` and `ObservabilitySettingsMixin`
  is classified.
- **Settings audit helper (`auth_sdk_m8.testing.settings_audit`).**
  `assert_settings_audit(cls, base_kwargs)` runs every check a service's
  test suite needs: classification completeness, `SecretStr` typing, the
  compatibility lists, redaction, distinct secrets, each class's malicious
  vectors and no echo of a refused value. `audit_classification`,
  `audit_instance` and `audit_vectors` run them one by one. The vectors
  are packaged as `auth_sdk_m8/testing/settings_vectors.json`
  (`load_settings_vectors`, schema `1`).
- **Unknown-key check (`auth_sdk_m8.core.env_keys`, settings validation
  `SV-Q4`).** `find_unknown_env_keys` and `EnvKeyPolicy` judge
  process-environment keys against a class's declared names: a key in a
  field's namespace or within two edits of a field is refused (see
  *Changed*). The module needs only the standard library. `CommonSettings`
  gains `declared_env_keys()`, `SECRET_FILE_SOURCE` (whether the class reads
  `<FIELD>_FILE` keys) and `RESERVED_ENV_PREFIXES` (allowed test or tooling
  prefixes); `VAULT_ENV_KEYS` lists the Vault keys. The settings audit
  gains `audit_environment` and a `reserved-prefix` check, and the vector
  file an `environment` section (`load_environment_vectors`).

- **Issuer compatibility verdict and `/meta` client** (`auth_sdk_m8.issuer`,
  new `issuer` extra: `httpx`, `packaging`; the hard dependencies stay
  pydantic-only). Generic building blocks for a consumer that refuses to
  start against an issuer it does not support. The SDK holds no service name
  or version: the caller passes the expected service and its floors.
  - `evaluate_issuer_compatibility(meta, *, expected_service,
    minimum_supported, recommended_minimum, error)` returns an
    `IssuerCompatibility` (`status` `compatible` / `incompatible` /
    `unknown`, a structured `code`, a bounded `reason`, the observed
    version, the expected specifier, `below_recommended`). It checks
    identity (`service` and `contract.name`) before the version. Versions
    are PEP 440; pre-release and local-label versions are judged in PEP 440
    order; an invalid version is `issuer-meta-version-missing`, never an
    exception. Issuer-supplied strings are capped and `repr`-escaped.
  - `derive_issuer_meta_url(jwks_uri)`: `{prefix}/.well-known/jwks.json` to
    `{prefix}/meta`, with no separate setting.
  - `parse_issuer_meta(status_code, body)` (pure) and
    `fetch_issuer_meta(url, *, client, timeout)`: one GET with the caller's
    `httpx.AsyncClient`, no redirects, a 64 KiB cap, no credentials, no
    retry. A timeout, transport error or 502/503/504 is a retryable
    `issuer-unreachable`; anything else that is not a `/meta` document is
    `issuer-meta-invalid`.
- **`ServiceContract.issuer_minimum_supported` and
  `issuer_recommended_minimum`**: optional, length-bounded strings a
  consumer uses to publish the issuer versions it requires. When unset they
  are omitted from the serialized `/meta`, so existing services serve the
  same document. A reader treats their absence as unknown.

### Security

- **A mistyped setting in the process environment no longer falls back to
  its default.** pydantic-settings refuses an undeclared key in a dotenv
  file but ignores one in the process environment, which is how compose
  passes `env_file`. `REDIS_PASSWROD=…` therefore left `REDIS_PASSWORD` at
  its default and `ENVIRONMNT=production` left the service in `local`.
  `CommonSettings` now refuses such keys at startup.
- **The Vault address and token are checked before Vault is contacted.**
  `SECRET_PROVIDER`, `VAULT_ADDR` and `VAULT_TOKEN` were read outside the
  model and never validated: a placeholder or malformed token was sent, and
  plain `http://` reached any host.
- **Control characters are refused on the raw input of every classified
  setting**, before parsing. pydantic's `HttpUrl` used to drop a CR/LF
  inside `FRONTEND_HOST`/`BACKEND_HOST` silently; the settings audit found
  it.
- **A refused `BACKEND_CORS_ORIGINS` entry is no longer echoed.**
  `parse_cors` named the offending origin in its error; it now names the
  entry's position (`at entry N`). Found by the settings audit.
- **The `changethis` placeholder always refuses startup (settings
  validation `SV-D1`).** `CommonSettings` refused it only as an exact,
  whole value of the four `secret_fields`, so a derived string
  (`changethis_x`), a nested value, a mapping such as a consumer registry
  and every other field passed. A new primitive,
  `auth_sdk_m8.core.placeholders`, finds a case-insensitive `changethis`
  in strings, `SecretStr`, bytes, paths, URLs, mappings, sequences, sets
  and models. `CommonSettings` runs it twice: before validation, over the
  raw input from every source, and after it, over the final model, so a
  code default is caught too. No environment is exempt. The error names
  each field path and never a value. The exact-match check in
  `enforce_secure_and_required_values` is removed; its message,
  `Insecure default value for …`, is replaced by
  `Placeholder value 'changethis' in …`.
- **PyJWT floor raised to `2.15.0`.** The `security` and `all` extras
  declared `PyJWT>=2.13.0`, so an install without the constraints file could
  still resolve `2.13.x` or `2.14.x`. `2.14.0` is still affected by
  PYSEC-2026-4141 and PYSEC-2026-4183, both fixed in `2.15.0`, and `2.13.0`
  by thirteen more. Both extras now declare `PyJWT>=2.15.0`. The shipped
  constraints already pinned `pyjwt==2.15.1`, so locked installs do not
  change.
- **Strict mode catches a wildcard CORS origin from `FRONTEND_HOST`.** The
  `STRICT_PRODUCTION_MODE` check looked for a bare `'*'` in
  `ALLOWED_ORIGINS`, which `CommonSettings` can never hold: `parse_cors`
  rejects any `*` in `BACKEND_CORS_ORIGINS`. But `FRONTEND_HOST`, an
  `HttpUrl`, accepts `http://*` or `https://*.example.com` and is appended to
  `ALLOWED_ORIGINS` without `parse_cors`. The check now matches `*` anywhere
  in an origin, so a strict-mode service with such a `FRONTEND_HOST` fails at
  startup. The message names the fields, never the values. Outside strict
  mode nothing changes. Starlette matches `allow_origins` exactly, so such
  an origin never matched a real browser origin.
- **The JWKS fetch never follows a redirect.** `JwksKeyResolver` fetched with
  `urllib.request.urlopen`, which follows redirects across schemes, so an
  `https://` `JWKS_URI` answering `302 Location: http://…` was fetched in
  clear text, where the key set could be swapped. The resolver now fetches
  through an opener that refuses every redirect: the fetch fails, and the
  stale cache (if any) is served as for any other fetch failure. The 1 MiB
  cap, timeout, throttle and stale fallback are unchanged. The `Location`
  value is not logged.
- **`JwksKeyResolver` refuses a plain `http://` URI unless
  `allow_insecure=True`.** The new keyword-only argument defaults to
  `False`, so the primitive is safe on its own. `build_access_validator`
  passes it from the same rule `check_config_health` applies to internal
  URLs, now exported as `config_health.internal_http_allowed`: `http` is
  allowed in `local` and `development`, or with `ALLOW_INTERNAL_HTTP=true`.
- **`check_config_health` reports an effective `fail_open` degradation
  mode.** With `STRICT_PRODUCTION_MODE=true` or `ENVIRONMENT=production`, a
  Redis-backed control whose effective mode is `fail_open` lets requests
  through unchecked while Redis is down. It is now fatal under
  `STRICT_PRODUCTION_MODE` and a warning in production. The message names
  each open control's setting, `RATE_LIMIT_FAILURE_MODE` first (the only
  one that defaults to `fail_open`), and no values. Settings objects
  without `effective_failure_mode` are not checked.

### Changed

- **Operator action required: an undeclared process-environment key in a
  setting's namespace now refuses startup.** A key that shares the first
  `_` token of a declared field (`DB_PASSWD`, `SESSION_COOKIE_DOMAIN`) or is
  within two edits of a field, its `<FIELD>_FILE` form or a Vault key
  (`ACESS_SECRET_KEY`, `DOMIAN`, `VAULT_ADR`) is refused; the error names
  the key and the nearest setting. Rename or remove it. Allowed: declared
  fields, `<FIELD>_FILE` while the class keeps the `_FILE` source,
  `SECRET_PROVIDER`/`VAULT_ADDR`/`VAULT_TOKEN`, `SESSION_MANAGER`, `EMAIL`
  and the class's `RESERVED_ENV_PREFIXES`. A test suite that sets its own
  keys in a settings namespace declares their prefix there.
- **Operator action required: the Vault keys are classified.**
  `SECRET_PROVIDER` must be `env` or `vault` (any case); `VAULT_ADDR` an
  `http(s)` URL with a host and no userinfo, with plain `http` to a dotted
  host only when the process environment sets `ALLOW_INTERNAL_HTTP=true`;
  `VAULT_TOKEN` and `/run/secrets/vault_token` the `secret.transport` form
  (32–4096 characters from `A-Z a-z 0-9 . _ ~ -`, four character classes).
  Current `hvs.`/`hvb.` tokens qualify; a legacy 26-character `s.` token, a
  dev-mode `root` token or one generated with `!` does not. An empty value
  still counts as unset.
- **A subclass that replaces `settings_customise_sources` without the
  `_FILE` source should set `SECRET_FILE_SOURCE = False`**, so a
  `<FIELD>_FILE` key it would ignore is refused instead.
- `CommonSettings` now states `extra="forbid"`. It was already the
  pydantic-settings default, so dotenv files and init arguments behave as
  before.
- **Operator action required: every SDK setting now meets its validation
  class.** A value accepted before may now refuse startup; the error names
  the field and the rule, never the value. In particular:
  - `ACCESS_SECRET_KEY`, `REFRESH_SECRET_KEY`, `REFRESH_SECRET_KEY_OLD`,
    `EVENT_SIGNING_KEY`, `SECRET_KEY` and the consumer `PRIVATE_API_SECRET`
    must be 32–4096 characters from `A-Z a-z 0-9 . _ ~ -` with an upper, a
    lower, a digit and one of `. _ ~ -` (the templates' documented rule;
    `$`, `#`, quotes, backslash and spaces are no longer accepted);
    `DB_PASSWORD`/`REDIS_PASSWORD` may no longer hold whitespace, `$`, `#`,
    quotes or backslash;
  - **every secret value of a service must be distinct** (for example
    `DB_PASSWORD` ≠ `REDIS_PASSWORD`, `ACCESS_SECRET_KEY` ≠
    `REFRESH_SECRET_KEY`), including secrets a subclass classifies;
  - `ACCESS_TOKEN_ALGORITHM` is one of `HS256`, `RS256`, `ES256`;
    `DB_ENGINE` is `InnoDB` and `DB_CHARSET` is `utf8mb4`;
  - URLs (`JWKS_URI`, `INTROSPECTION_URL`, `FRONTEND_HOST`,
    `BACKEND_HOST`) are `http`/`https` with a host, no userinfo and no
    fragment; **plain `http://` to a dotted host needs
    `ALLOW_INTERNAL_HTTP=true`** in every environment (a single-label
    service name, `localhost`, `*.localhost` or loopback does not);
  - `TOKEN_ISSUER`/`TOKEN_AUDIENCE` are a URL or a plain name, without
    spaces, quotes or shell metacharacters; key and SSL file paths are
    absolute and normalized; `METRICS_GROUPS` holds only `all`, `traffic`,
    `performance`, `reliability`, `health` and `auth`;
  - numbers are bounded: token lifetimes, `JWKS_CACHE_TTL_SECONDS`
    (1–86400), `HSTS_MAX_AGE` (0–63072000), ports (1–65535).
- **`SENTRY_DSN` is now an optional `SecretStr`** (class `secret.material`,
  `http(s)://key@host/project`), so it is redacted from dumps. Code that read
  it as a URL calls `.get_secret_value()`.
- **A blank optional setting reads as unset**, for example `REDIS_SSL_CA=`
  or `REFRESH_SECRET_KEY_OLD=` in an env file.
- **`ALLOW_INTERNAL_HTTP=true` logs a warning at every start**
  (`check_config_health`).
- `secret_fields`, `secret_keys` and `passwords` now list every classified
  secret (`SECRET_KEY`, `REFRESH_SECRET_KEY_OLD`, `EVENT_SIGNING_KEY`,
  `SENTRY_DSN` added), so the issuer's debug dump redacts them too.
- **Operator action required: any setting that contains `changethis` now
  refuses startup**, in every environment, including `local` and
  non-secret fields (`DB_USER=changethis_user`, `ACCESS_KEY_ID=changethis_hex_kid`).
  Replace every placeholder, derived forms included, before upgrading.
- **Behaviour change:** in `staging` or `production`, an `http://`
  `JWKS_URI` without `ALLOW_INTERNAL_HTTP=true` now fails when the validator
  is built. It used to start with a warning, and strict mode already made it
  fatal. Set `ALLOW_INTERNAL_HTTP=true` when the issuer is reached over a
  trusted internal network, or use `https`. Code that constructs
  `JwksKeyResolver` directly with an `http://` URI must pass
  `allow_insecure=True`.
- **Behaviour change: `AUTH_STRICT_MODE` follows the production gate when
  it is not set.** Its default was a bare `false`. When the key is set
  neither in the environment nor as an argument, it now resolves to
  `ENVIRONMENT == "production" or STRICT_PRODUCTION_MODE`, before any
  subclass validator runs. A production or strict deployment that relied on
  the old default now fails closed on every Redis-backed control, so a
  Redis outage returns 503 on rate-limited routes instead of letting them
  through. To keep per-control modes, set `AUTH_STRICT_MODE=false`
  explicitly; `check_config_health` then reports any control left
  `fail_open`. `local`, `development` and `staging` without
  `STRICT_PRODUCTION_MODE` are unchanged. The derived value stays out of
  `model_fields_set`.

## [3.4.1] - 2026-12-15

Patch release: settings errors no longer print configuration values. No API,
schema or settings-key change; consumers pick it up by moving their floor to
`3.4.1` (`fastapi-m8` `4.8.1`, `fa-auth-m8` `2.5.1`).

### Security

- **Settings errors no longer print configuration values.** A
  `CommonSettings` validation error used pydantic's default text, which
  appends `input_value=`. For a model-level check (the refresh-algorithm,
  Redis, strict-binding and production checks) that is the whole input dict,
  shortened, so a boot error could show values read from kwargs, the
  environment, `.env`, a `*_FILE` mount or Vault. For a field error it is the
  rejected value itself. `CommonSettings.model_config` now sets
  `hide_input_in_errors=True`. Errors still name the field and the rule.
  Pydantic merges the setting into every subclass, including one that
  declares its own `model_config` (`fastapi-m8`'s `ConsumerServiceSettings`
  and each service's `Settings`), and nested models such as `fa-auth-m8`'s
  `ConsumerCredentialConfig` are covered. Services get it when they pin the
  release that carries it. `media-worker-m8`, which has no SDK dependency,
  has the same fix in `1.0.7` (mano8/media-worker-m8#34).

## [3.4.0] - 2026-12-08

Minor release: OAuth provider ids are an open set, and the profile fields of
an OAuth sign-in and of a token follow one provider-neutral rule (S1FA, C4).
Additive for every caller that compares a provider against the
`AuthProviderType` constants.

### Added

- `auth_sdk_m8.utils.profile`: `normalize_profile_fields(name, email, avatar,
  *, allow_http=False)` returning `ProfileFields`, the one producer of an OAuth
  sign-in's user fields for every provider. `name` is stripped, empty becomes
  `None`, and it is cut at `MAX_FULL_NAME_LENGTH` (100). `avatar` is kept
  unchanged only when it is an absolute `https` URL (`http` with
  `allow_http`) with a valid host and at most `MAX_AVATAR_URL_LENGTH` (255)
  characters; anything else becomes `None` and a URL is never truncated.
  `email` is normalized and required (`ValueError` when missing).
  `normalize_profile_name`, `normalize_avatar_url`, `normalize_token_name`
  and `normalize_token_avatar` are exported on their own.
- `ProviderId` and `PROVIDER_ID_PATTERN` (`^[a-z][a-z0-9_-]{1,31}$`) in
  `auth_sdk_m8.schemas.base`.

### Changed

- `SessionModel.provider` is a `ProviderId`: a session of any well-formed
  provider id parses. `AuthProviderType` keeps `PASSWORD` and `GOOGLE` as
  constants; being a `str` enum, `AuthProviderType.GOOGLE == "google"` still
  holds.
- `UserPayloadData` (and so `TokenAccessData`, `TokenUserData`,
  `TokenPayload`) and `UserModel` normalize `full_name` and `avatar` in a
  `before` validator that never rejects. `""`, a relative URL, `data:`,
  `javascript:` and a URL over 255 characters become `None`; `http` and
  `https` avatars are kept, since the issuer stores both on profiles. A token
  signed by an older issuer with `avatar: ""` now yields `avatar=None`.
- `mount_service_meta`: `/meta` serves the class of the meta it is given, so a
  service can publish a `ServiceMeta` subclass with extra public fields
  (`fa-auth-m8` adds `oauth_providers`).
- `auth_oauth_attempts_total`: the `provider` label is a configured provider
  id, no longer only `google`.

---

## [3.3.0] - 2026-12-06

Minor release: per-consumer credentials can be rotated with no refusal window.
Additive; a single-digest configuration behaves as before.

### Added

- `ConsumerCredential` holds up to two digests for one client id — the current
  secret and the next one — through the new optional `next_digest` /
  `next_salt` fields. `ConsumerCredential.from_encoded` and
  `ConsumerCredentialRegistry.from_encoded` accept one encoded string or a
  **list** of at most two; `create` / `from_secrets` accept a list of two
  plaintext secrets. A third digest, an empty list or a repeated digest is
  refused at load. A tuple value in a registry mapping is still read as
  `(material, scopes)`.
- `ConsumerCredential.encoded_secrets`, `held_digests` and `digest_count`;
  `ConsumerCredentialRegistry.overlapping_client_ids`, which names the ids
  holding two digests so an overlap left in place can be reported.
- `MAX_DIGESTS_PER_CLIENT` (`2`), exported from `auth_sdk_m8.security`.

### Changed

- `ConsumerCredential.verify_secret` always runs exactly two constant-time
  hash-and-compare operations and never stops at the first match. A
  single-digest credential pads the second slot (its result is discarded), and
  the registry's unknown-id throwaway does the same, so timing reveals neither
  which slot matched nor whether an id holds an overlap. A single-digest check
  therefore costs one extra SHA-256 call.
- `ConsumerCredential.encoded_secret` returns the first held digest.
- The registry still refuses a duplicate client id: an overlap is one
  credential with two digests, never two credentials under one id.

### Documentation

- `SECURITY.md`: *Rotating a per-consumer credential with no refusal window*.

---

## [3.2.3] - 2026-12-06

Metadata and release-workflow release. No API or behaviour change.

### Changed

- Packaging: `pyproject.toml` declares `license = "MIT"` and
  `license-files = ["LICENSE"]` (PEP 639) and drops the `License ::`
  classifier, so the wheel carries `License-Expression: MIT`. The licence
  itself is unchanged.
- CI: the release `sbom` job scans the built wheel installed with its `[all]`
  extras, not the checkout, and checks the SBOM declares `auth-sdk-m8` at the
  tag's version under `MIT` before attaching it. `pypi-publish` waits for it,
  so a release whose SBOM fails the check publishes nothing to PyPI.

### Fixed

- The release SBOM listed only GitHub Actions and left the root package at
  `NOASSERTION`; it now declares the package, its licence and its runtime
  dependencies.

---

## [3.2.2] - 2026-12-01

Maintenance release: pinned dependency and CI updates only. No API or
behaviour change.

### Changed

- Runtime constraints (`constraints.txt`): `pyjwt` 2.13.0 → 2.15.1,
  `python-dotenv` 1.2.2 → 1.2.4, `psycopg2-binary` 2.9.12 → 2.9.13,
  `greenlet` 3.5.4 → 3.5.6.
- Dev and CI constraints (`constraints-all.txt`): `pyjwt` 2.13.0 → 2.15.1,
  `python-dotenv` 1.2.2 → 1.2.4, `psycopg2-binary` 2.9.12 → 2.9.13,
  `greenlet` 3.5.3 → 3.5.6, `pyparsing` 3.3.2 → 3.3.3.
- CI: `actions/setup-python` 7.0.0 → 7.1.0, `actions/upload-artifact`
  7.0.1 → 7.0.2, `actions/download-artifact` 8.0.1 → 8.0.2,
  `anchore/sbom-action` 0.24.2 → 0.24.3, `pypa/gh-action-pypi-publish`
  pinned to its current `release/v1` commit.

### Fixed

- `auth_sdk_m8/testing/authorization_matrix.json` regenerated for the new
  `sdk_version` and content checksum.

---

## [3.2.1] - 2026-10-19

Maintenance release: pinned dependency and CI updates only. No API or
behaviour change.

### Changed

- Runtime constraints (`constraints.txt`): `cryptography` 50.0.0 → 50.0.1,
  `idna` 3.18 → 3.20.
- Dev and CI constraints (`constraints-all.txt`): `cryptography` 49.0.0 →
  50.0.1, `idna` 3.18 → 3.20, `mypy` 2.1.0 → 2.3.1, `librt` 0.13.0 → 0.15.0,
  `redis` 8.0.1 → 8.1.0.
- CI: `codecov/codecov-action` 7.0.0 → 7.1.1.

### Fixed

- `auth_sdk_m8/testing/authorization_matrix.json` regenerated for the new
  `sdk_version` and content checksum.

---

## [3.2.0] - 2026-09-10

Consumer half of `J3` (`fa-auth-jwks-kid-key-binding-plan-2026-09-08`, `W2`).
Closes the recovery gap `fa-auth-m8 2.1.0`'s dual-key JWKS overlap window
(`W1.3`) opened on the issuer side but that this SDK could not yet consume.

### Added

- `JwksKeyResolver.refresh(kid)` — forces one throttled refresh for a `kid`
  that is already cached, returning the current key or `None` when the
  refresh was throttled away or the `kid` is gone from the refreshed set.
- `RefreshableKeyResolver` — a `Protocol` marking resolvers that support
  `refresh()`. A plain `KeyResolver` is untouched; the escalation is opt-in.
- `TokenValidator` re-resolves once on `InvalidSignatureError` when the
  configured resolver satisfies `RefreshableKeyResolver`, and retries only
  when the refreshed key material actually differs from what just failed.

### Fixed

- **Signature-failure escalation (`J3`, consumer half).** `JwksKeyResolver`
  previously refreshed early only on an *unknown* `kid`; when the key behind
  a known `kid` changed — a re-issued key under a reused `ACCESS_KEY_ID`, or a
  label that never named its key — the cache kept answering the lookup while
  every live signature failed, for up to `JWKS_CACHE_TTL_SECONDS` (longer
  under the stale-cache fallback). Recovery now costs one throttled refresh
  interval (`_MIN_REFRESH_INTERVAL`, 10 s) instead of one TTL (default 300 s).
  The trigger is attacker-supplied — anyone can present a real `kid` with a
  forged signature — so the escalation shares the existing fetch throttle and
  lock: a flood of invalid signatures still costs at most one fetch per
  interval, the same ceiling that already bounded unknown-`kid` floods.

### Verified

- Multi-key JWKS parsing was already correct — `_refresh` caches every `kid`
  in the response, not just the first — and now carries a dedicated
  regression test: a two-key JWKS populates two cache entries, and tokens
  signed under either `kid` verify independently. This is the property the
  issuer's `W1.3` dual-key overlap window depends on.

### Documentation

- `README.md` — the JWKS consumer section now documents multi-key caching and
  the signature-failure escalation alongside the existing unknown-`kid`
  behavior.
- `SECURITY.md` — the leaked-access-key incident response no longer tells
  operators to wait out `JWKS_CACHE_TTL_SECONDS` or restart every consumer;
  it describes the dual-key overlap window and the escalation path instead.

---

## [3.1.3] - 2026-08-15

### Added

- `tests/test_changelog_version_parity.py` — asserts the current
  `auth_sdk_m8.__version__` has a matching `## [x.y.z]` heading in
  `CHANGELOG.md`, and that no two headings claim the same version, so a
  release can no longer ship undocumented (`A32-changelog-version-parity`).

### Fixed

- `auth_sdk_m8/testing/authorization_matrix.json` regenerated — the fixture
  embeds `sdk_version` and a content checksum, both of which drift with every
  version bump; `scripts/generate_authorization_fixture_matrix.py` re-run and
  committed per its own documented convention (same shape as the `3.1.1` and
  `3.1.2` "update checksum" commits below).

### Changed

- **Breaking:** floor raised to Python 3.12 (`requires-python`, classifiers,
  and the CI test matrix all dropped 3.11).

### Documentation

- Backfilled the `3.1.1` and `3.1.2` changelog entries below, reconstructed
  from Git history.

---

## [3.1.2] - 2026-08-03

### Fixed

- `auth_sdk_m8/testing/authorization_matrix.json` checksum updated to match
  its content (the fixture's own drift lock, tripped by the `3.1.1` checksum
  update below).

### Changed

- Dependency constraints refreshed in `constraints.txt` and
  `constraints-all.txt`.

---

## [3.1.1] - 2026-08-03

### Fixed

- `auth_sdk_m8/testing/authorization_matrix.json` checksum updated to match
  its content.

### Changed

- Dependabot bumps: `filelock` to `3.32.0`, `typing-extensions` to `4.16.0`,
  `librt` to `0.13.0`, `fastapi` to `0.140.13`, `stevedore` to `5.9.0`.
- CI action bumps: `pypa/gh-action-pypi-publish` to `1.14.2`,
  `actions/checkout` to `7.0.1`, `actions/setup-python` to `7.0.0`.

### Documentation

- README formatting cleanup.

---

## [3.1.0] - 2026-07-23 · Expanded canonical fixture matrix (Phase 5, FIXTURE-01, §5.5)

### Added

- `auth_sdk_m8/testing/authorization_matrix.json` schema version bumped to
  `"2"` (additive over `"1"`), adding four new sections consumed by
  `fastapi-m8`, `fa-auth-m8`, and `security-tests-m8`:
  - `jti_status_fixtures` — v1 and v2 request/response shapes, including a
    subject-mismatch case and an unsupported-schema-version probe.
  - `api_key_introspection_fixtures` — request/active/inactive response
    shapes plus the issuer- and consumer-side HTTP status matrix
    (`401`/`403`/`429`+`Retry-After`/`503`).
  - `local_remote_principal_equivalence` — paired local/remote
    `ApiKeyPrincipal` fixtures for every role × access-mode combination.
  - `audience_and_capability_policy_matrix` — the audience/access-mode/
    capability-ceiling decision table, including the always-ceiling-denied
    `admin`/`superadmin` required-role rows.
- `scripts/generate_authorization_fixture_matrix.py` regenerates all of the
  above deterministically; `tests/test_fixture_matrix.py` gained matching
  coverage and still proves the checked-in JSON matches generator output.

No existing field of the `"1"` matrix changed shape or meaning.

---

## [3.0.0] - 2026-07-17 · Canonical role/flag authorization model, API-key introspection, generation-backed revocation · **BREAKING**

### Added — Authorization contract and fixtures (Phase 1)

The SDK now owns the **canonical role/flag invariant** and reusable authorization predicates. New public API:

- **`auth_sdk_m8.schemas.shared`** (authorization):
  - `RoleType` enum: `SUPERADMIN`, `ADMIN`, `WRITER`, `READER` (canonical values).
  - `has_minimum_role(user_role, min_role)` — privilege predicate; `SUPERADMIN` requires both `role == SUPERADMIN` and `is_superuser == True`.
  - `has_superuser_privileges(role, is_superuser)` — dual-evidence guard; true only when role is `SUPERADMIN` and flag is `True`.
  - `is_valid_role_auth(role, is_superuser)` — consistency check; raises `ValueError` when `is_superuser == True` but role is not `SUPERADMIN`.
  - `APIKeyPrincipal` — minimal principal shape for local and remote API-key introspection paths (`user_id`, `role`, `is_superuser`, `is_active`).
  - `ApiKeyIntrospectionRequest` / `ApiKeyIntrospectionResponse` — request body accepts raw key via `SecretStr` (never logged); response shape with `active: true` or `active: false` (generic inactive).
  - Schema version enforcement — unknown versions fail-closed; mismatch between consumer and issuer blocks authorization.

- **JTI status v2 response** (`auth_sdk_m8.schemas.auth`):
  - `JtiStatusResponseV2Active` — active: `user_id`, `auth_generation` (BIGINT), `schema_version`.
  - `JtiStatusResponseV2Inactive` — generic inactive shape for every revocation cause.
  - `SessionRevokedEventV2` — additive fields for generation-backed revocation: `auth_generation`, `event_type`, `version`, durable `event_id`.
  - v1 schemas retained for rolling-compatibility tests.

- **`API_KEY_INTROSPECTION` scope** in `ConsumerScope`.

- **Exhaustive authorization test suite** (`tests/test_authorization.py`) with property-based predicate coverage and canonical/mismatched JWT fixtures signed with a trusted test key. 100% coverage enforced.

### Changed — Role/flag consistency (Phase 1, Phase 2 breaking changes)

The SDK **enforces `is_superuser <=> role == SUPERADMIN`** everywhere: token payload creation, validation, and `UserModel` construction. Token mismatches are mapped to typed SDK `InvalidToken` errors with bounded, secret-free observability.

- **Breaking: token validation** — a token with `is_superuser=True` but `role != SUPERADMIN` (or vice versa) is rejected with `InvalidToken(reason="invalid_claim")`.
- **Breaking: `UserModel` construction** — passing `role=WRITER` and `is_superuser=True` raises `ValidationError` at model validation time.
- Existing tokens with valid role/flag pairs continue to validate without change.

**Migration:** tokens issued before this release that have mismatched role/flag pairs are now invalid and must be re-issued by the issuer running `fa-auth-m8 >=2.0.0`.

### Changed — dialect declaration (`SELECTED_DB`)

- `CommonSettings.SELECTED_DB` gains `"Mariadb"`: `Literal["Mysql", "Mariadb", "Postgres"]`. MariaDB and MySQL share the `mysql+pymysql` driver family (`SQLALCHEMY_DATABASE_URI` builds the same URI for both), but they are distinct **declared and verified server dialects** — `"Mysql"` is valid only against a real MySQL server.
- **Breaking configuration migration:** deployments that run MariaDB and currently declare `SELECTED_DB=Mysql` must change the setting to `SELECTED_DB=Mariadb`. This SDK release does not enforce the distinction itself (no runtime dialect verification lives in the SDK); the issuer-side fail-closed startup verification lands in `fa-auth-m8 2.0.0`. Update configuration ahead of upgrading the issuer.

### Removed — deprecated in 2.1.0 · **BREAKING** (same as 2.0.0)

This bump folds into `2.x`-only removals from 2.0.0 and 2.1.0 now that `3.x` is the new release line:

- **Redis Pub/Sub event bus** — `auth_sdk_m8.redis_events` package is gone; use `AuthEventStreamClient`.
- **`ComSecurityHelper.decode_access_token`** — use `TokenValidator` (via `build_access_validator`).
- **`TOKEN_ALGORITHM` knob** — set `ACCESS_TOKEN_ALGORITHM` directly.
- **Module-level `settings_customise_sources()`** — dropped in favor of the classmethod on `CommonSettings`.
- **Implicit shared `PRIVATE_API_SECRET` bare-token model** — per-consumer credentials are now required; `auth_provider` is mandatory in `AuthEventStreamClient`.

**Migration:** raise the floor to `auth-sdk-m8>=3.0.0,<4.0.0`. Replace any existing `2.x` migration steps with the 3.0.0 bearer: the canonical role/flag predicate must be enforced at the issuer level before consumers can validate. Follow `fastapi-m8 4.0.0` and `fa-auth-m8 2.0.0` (contract `2.0`) release notes for the full coordinated migration path.

### Fixed

- 100% test coverage verified with bundled `wheel`/`sdist` export test.

---

## [2.1.1] - 2026-07-02 · Dependency updates + CI consolidation

### Changed

- Bumped transitive dependency pins in `constraints-all.txt`:
  `redis` 8.0.0→8.0.1, `anyio` 4.14.0→4.14.1, `ruff` 0.15.17→0.15.20,
  `greenlet` 3.5.2→3.5.3, `ast-serialize` 0.5.0→0.6.0.
- Bumped GitHub Actions pins: `actions/checkout` v6.0.2→v7.0.0,
  `actions/setup-python` v6.2.0→v6.3.0,
  `codecov/codecov-action` v6.0.1→v7.0.0,
  `gitleaks/gitleaks-action` v2.3.0→v3.0.0.

### Fixed (CI)

- Consolidated two overlapping CI workflows into one: merged the
  `secret-scan` (Gitleaks) job from `ci.yml` into `CI.yaml`, then
  removed the redundant `ci.yml`.

---

## [2.1.0] - 2026-06-25 · Per-consumer / service-token auth for the SSE event stream (9.1) + `PRIVATE_API_SECRET` shared-model retirement

### Added

- **`AuthEventStreamClient` requires an `auth_provider`** so a consumer in
  per-consumer mode can authenticate the SSE event stream, closing the Phase 9.1
  event-stream gap. The client previously hard-coded a single `X-Internal-Token`
  header, so a consumer whose issuer runs a `PRIVATE_API_CONSUMERS` registry
  could authenticate only the introspection call, not the stream.
  - The provider's `headers()` is called once **per connection attempt**, so a
    dynamic provider refreshes its credential on every reconnect; a `401` on
    connect `invalidate()`s the provider so the next reconnect mints a fresh
    credential. The client takes ownership of the provider and closes it on
    `stop()`.
- **`auth_sdk_m8.security.internal_auth`** — a framework-agnostic emission-side
  contract for private-call auth headers (the issuer-side verification
  primitives already live in `consumer_auth`):
  - `InternalAuthProvider` — a `runtime_checkable` `Protocol`
    (`headers()` / `invalidate()` / `close()`) any transport can drive (the SSE
    client here, a consumer's revocation HTTP client). `fastapi-m8`'s dynamic
    service-token provider already satisfies it structurally.
  - `StaticInternalAuth` + `static_internal_auth(secret, *, client_id)` — the
    static **bootstrap** (`X-Internal-Client` + `X-Internal-Token`) header shape.
    `client_id` is **required**.
- Exported `InternalAuthProvider`, `StaticInternalAuth`, `static_internal_auth`,
  and `INTERNAL_TOKEN_HEADER` from `auth_sdk_m8.security`.

### Removed — `PRIVATE_API_SECRET` shared-secret model retired · **BREAKING**

The legacy single shared `PRIVATE_API_SECRET`, presented as a lone
`X-Internal-Token` with no consumer id, is gone from the SDK's emission side —
per-consumer credentials are now the **only** private-API auth path, so every
caller is identifiable and individually revocable. The gate is cleared: every
live consumer already emits per-consumer credentials (`fastapi-m8` 3.1.0,
`media-service-m8` 2026-06-25), and the `2.x` line is not yet consumed by any
live stack, so the breaking removal folds into this minor (no new major).

- **`AuthEventStreamClient(private_api_secret=…)` removed** — pass `auth_provider`
  (a per-consumer or service-token `InternalAuthProvider`) instead; it is now a
  required keyword. Omitting it raises `ValueError`.
- **`static_internal_auth(secret)` token-only shape removed** — `client_id` is
  now a required keyword-only argument and must be non-empty (a `ValueError` is
  raised otherwise). The builder produces the bootstrap pair only.

**Migration:** replace `AuthEventStreamClient(..., private_api_secret=s)` with
`AuthEventStreamClient(..., auth_provider=static_internal_auth(s, client_id=<id>))`
(or a dynamic service-token provider), and add `client_id=` to any
`static_internal_auth` call. `PRIVATE_API_SECRET` stays valid as the *value* of a
consumer's per-consumer bootstrap secret. Deep-`/health` detail gating
(`make_internal_token_authorizer`) and the `/metrics` scrape credential
(`make_scrape_credential_guard`) are a separate operational surface and are
unchanged.

### Changed

- `INTERNAL_TOKEN_HEADER` is now defined in the framework-agnostic
  `security.consumer_auth` (next to `INTERNAL_CLIENT_HEADER`) and re-exported
  from `security.guards`; the importable name `security.guards.INTERNAL_TOKEN_HEADER`
  is unchanged, so existing consumers (e.g. `fastapi-m8`) are unaffected.

> **Folds into the `2.x` minor while `2.x` stays unconsumed.** Per the post-1.0
> semver note, the published `2.0.x` line is not yet consumed by any live stack,
> so the 9.1 event-stream provider **and** the `PRIVATE_API_SECRET` shared-model
> retirement land together in this `2.1.0` minor — before any live stack adopts
> the `2.x` line — rather than forcing a new major. The matching `fastapi-m8`
> follow-on (route `build_event_stream_client` through `build_internal_auth`)
> already drives the stream via `auth_provider`.

## [2.0.1] - 2026-06-23

### Changed

- Raise the `[config]` (and `[all]`) `pydantic-settings` floor from `>=2.14.1`
  to `>=2.14.2`. 2.14.2 is a patch release whose only functional change hardens
  the nested-secrets source against symlink escape/loop traversal; `CommonSettings`
  does not use that source, so the bump is non-breaking and pulls in the security
  fix for any consumer that does. Reproducible-build constraints regenerated.

## [2.0.0] - 2026-06-23

### Removed — deprecated APIs dropped for 2.0.0 · **BREAKING**

The 2.0.0 major removes every previously-deprecated surface:

- **Redis Pub/Sub event bus** — the `auth_sdk_m8.redis_events` package
  (`EventBus`, `EventPublisher`, `EventSubscriber`) is gone. Deprecated in
  1.2.0; superseded by the fa-auth SSE bridge
  (`auth_sdk_m8.events.AuthEventStreamClient`). The HMAC-SHA256 signing helpers
  (`serialize`/`deserialize`, formerly `redis_events/_signing.py`) were **not**
  deprecated and are retained — relocated to `auth_sdk_m8.events._signing`
  (the SSE bridge reuses them; `EVENT_SIGNING_KEY` is unchanged). The `[redis]`
  extra stays — it now installs the client used by the JTI blacklist
  (`AccessTokenBlacklist`).
- **`ComSecurityHelper.decode_access_token`** — removed. Use `TokenValidator`
  (via `build_access_validator`). The internal
  `LEGACY_ACCESS_TOKEN_VALIDATION_CONFIG` constant is removed with it.
- **`TOKEN_ALGORITHM` settings knob** — removed. Set `ACCESS_TOKEN_ALGORITHM`
  directly (refresh tokens remain HS256-only, still enforced). The seeding
  validator is gone.
- **Module-level `settings_customise_sources()`** in `auth_sdk_m8.core.config`
  — removed. Vault/`_FILE` source ordering is handled automatically by the
  `CommonSettings.settings_customise_sources` classmethod; subclasses must drop
  the `settings_customise_sources=...` entry from their `model_config`.

**Migration:** raise the floor to `auth-sdk-m8>=2.0.0,<3.0.0`. Replace any
`decode_access_token` call with a `TokenValidator`, rename `TOKEN_ALGORITHM` →
`ACCESS_TOKEN_ALGORITHM`, drop the module-level `settings_customise_sources`
import/`model_config` override, and switch any remaining Redis-bus code to the
SSE bridge.

### Added — per-consumer credential verification primitives (Phase 9.1, near-term)

New `auth_sdk_m8.security.consumer_auth` module: the framework-agnostic building
blocks for replacing the single shared `PRIVATE_API_SECRET` (one secret every
consumer presents, rarely rotated, fleet-wide blast radius) with a **map of
consumer ids → hashed, scoped per-consumer secrets**. Callers present
`X-Internal-Client` + `X-Internal-Token`; the issuer authorizes a private
operation only when the matched credential carries the required scope.

- **`ConsumerScope`** (`StrEnum`) — well-known scopes (`introspection`,
  `event-stream`, `user-create`); custom scope strings are also accepted.
- **`ConsumerCredential`** — a client id, a salted SHA-256 digest
  (`sha256$<salt_hex>$<digest_hex>`, never plaintext), and a granted-scope set.
  `create()` hashes a plaintext secret; `from_encoded()` is the load path;
  `verify_secret()` is a constant-time check; scopes are **deny-by-default**.
- **`ConsumerCredentialRegistry`** — id → credential lookup (`from_secrets` /
  `from_encoded`). `verify()` reports unknown-client and wrong-secret
  **identically** and runs a constant-time digest comparison in both branches
  (no client-enumeration oracle); `authorize()` adds scope enforcement, raising
  `ConsumerAuthenticationError` (401-shaped) or `ConsumerScopeError`
  (403-shaped).
- **`make_consumer_authorizer`** (in `security.guards`) — a FastAPI dependency
  that reads the two headers, authorizes against a registry, and injects the
  matched `ConsumerCredential` into the route (`401` on bad/unknown credential,
  `403` on scope violation). The per-consumer successor to
  `make_internal_token_authorizer` / `make_scrape_credential_guard`.

This is the SDK's verification half of 9.1; issuing/persisting the credential
map and the medium-term bootstrap-secret → short-TTL scoped service-token
exchange remain the issuer's (`fa-auth-m8`) concern. `/metrics` keeps its static
scrape credential (no token model). Additive — no existing behaviour changes.

### Added — service-identity and mTLS guidance (Phase 9.2)

`SECURITY.md` gains a new **"Service identity and mTLS"** section that answers
the "internal HTTPS?" question once and for all:

- **Single-host baseline** — plain `http://` on Docker container-DNS is
  acceptable; `check_config_health` warns in production (item 1.3) but lets
  operators opt in via `ALLOW_INTERNAL_HTTP=true`. App-layer guards are
  the primary control regardless.
- **Multi-host: when mTLS applies** — when services span physical or virtual
  hosts, mTLS is the correct network-layer control. Reference Traefik
  file-provider configuration covers: CA/cert generation, the internal
  entrypoint with `RequireAndVerifyClientCert` (TLS 1.3 floor), router and
  service wiring in `dynamic_conf.yml`, and container cert mounts.
- **Migration path** — run token + mTLS together during rollout
  (`X-Internal-Token` / `X-Internal-Client` + mTLS at proxy). The app-layer
  guard remains the primary control; mTLS is defense-in-depth. The shared
  `PRIVATE_API_SECRET` can be retired once mTLS is proven and the per-consumer
  credential model (item 9.1 issuer side) is deployed.
- **Service-mesh alternative** — for Kubernetes/Istio/Linkerd/Consul Connect,
  delegate mTLS to the sidecar/CNI; app-layer guards are unchanged.

No code change — this is a deployer-guidance document.

### Changed — single-mount `{prefix}/ping` · **BREAKING** (2.0.0)

`mount_service_meta` now registers **exactly one** `/ping` route, at the
effective prefix:

- **Prefix set** (e.g. `API_PREFIX=/media`): `/ping` is served **only** at
  `{prefix}/ping` (`/media/ping`) and is **published in the OpenAPI schema**. The
  root `/ping` is **no longer mounted**.
- **No prefix**: `/ping` stays at the root, as before.

Previously the root `/ping` was always mounted *plus* a hidden
(`include_in_schema=False`) `{prefix}/ping` copy. That produced an
invisible-in-`/docs` liveness route and a duplicate operation. The new behaviour
makes the published path match the proxy-routable path and removes the
duplicate. The internal `_build_ping_router` `in_schema` parameter is removed.

**Migration:** services fronted by a prefix-routing proxy (Traefik
`PathPrefix({prefix})`) are unaffected — they already probe `{prefix}/ping`. Any
liveness/healthcheck that hits the **root** `/ping` of a *prefixed* service must
switch to `{prefix}/ping`. Services with no `API_PREFIX` are unaffected.

This breaking change is why the next release is **2.0.0** (the deferred
auth-sdk-m8 major). Consumers must raise their floor to
`auth-sdk-m8>=2.0.0,<3.0.0` and update any tests asserting the old dual-mount.

### Security hardening — startup config health checks (Phases 1.0, 1.2, 1.3)

#### Phase 1.0 — baseline security-validator regression tests

Codifies the existing security invariants in `CommonSettings` as an explicit
regression suite (`tests/test_validator_baselines.py`) so they cannot silently
regress across future changes:

- All `secret_fields` reject the literal `changethis` placeholder at validation
  time.
- Password fields (`DB_PASSWORD`, `REDIS_PASSWORD`) enforce `PASSWORD_REGEX`
  (8+ chars, upper, lower, digit, special, no spaces).
- Secret-key fields (`ACCESS_SECRET_KEY`, `REFRESH_SECRET_KEY`) enforce
  `SECRET_KEY_REGEX` (32+ chars, upper, lower, digit, non-alphanumeric).
- `EVENT_SIGNING_ENABLED=true` requires a strong `EVENT_SIGNING_KEY` at boot.
- `TOKEN_STRICT_VALIDATION=true` requires both `TOKEN_ISSUER` and
  `TOKEN_AUDIENCE` at boot (fail-closed; missing either raises at model
  validation time).
- Error messages are operator-actionable: they name the failing field and state
  the fix.

No production code changes in this phase.

#### Phase 1.2 — `ALLOWED_HOSTS` field and production host-header gate

- **`CommonSettings.ALLOWED_HOSTS`** (`Optional[List[str]]`, default `None`) —
  comma-separated or list-valued; intended as the allowlist for Starlette
  `TrustedHostMiddleware`. An empty string or empty list normalises to `None`.
- **`_check_allowed_hosts_config()`** in `config_health.py` — called by
  `check_config_health()` at startup:
  - `ALLOWED_HOSTS` not configured in production: warning (operators should
    restrict Host headers).
  - `ALLOWED_HOSTS` not configured under `STRICT_PRODUCTION_MODE`: fatal
    (`ConfigurationError`).
  - `ALLOWED_HOSTS` contains `'*'` under `STRICT_PRODUCTION_MODE`: fatal.
  - Non-prod, non-strict, or explicitly configured hosts: no-op.
  - Settings type without the attribute is a no-op (backward-compatible).

#### Phase 1.3 — `ALLOW_INTERNAL_HTTP` field and inter-service http:// URL gate

- **`CommonSettings.ALLOW_INTERNAL_HTTP`** (`bool`, default `False`) —
  break-glass opt-in for services where `JWKS_URI` / `INTROSPECTION_URL` point
  at plain `http://` because all traffic is confined to a trusted internal
  Docker network.
- **`_check_internal_url_config()`** in `config_health.py` — called by
  `check_config_health()` at startup for `JWKS_URI` and `INTROSPECTION_URL`:
  - `local` / `development` environments: always allowed (Docker bridge).
  - `ALLOW_INTERNAL_HTTP=true`: exempt regardless of environment.
  - `staging` / `production` + `http://`: warning.
  - `staging` / `production` + `http://` + `STRICT_PRODUCTION_MODE`: fatal
    (`ConfigurationError`).
  - `https://` or field not set: always passes.

#### Phase 1.4 — shared app-layer guards for `/metrics` and deep `/health`

New `auth_sdk_m8.security.guards` module (requires the `fastapi` extra, like
`security.headers`). Provides proxy-independent app-layer primitives so the
guarantee for sensitive operational surfaces survives a reverse-proxy swap or
misconfiguration — proxy route-hiding stays defense-in-depth, not the primary
control. `fa-auth-m8` and `fastapi-m8` consume these instead of each
re-deriving its own `X-Internal-Token` comparison:

- **`compare_secret(provided, expected)`** — `None`/empty-safe, constant-time
  secret comparison (`secrets.compare_digest`). A missing header or unset
  secret yields `False` rather than a spurious empty-string match.
- **`extract_bearer_token(request)`** — parses `Authorization: Bearer <token>`
  (case-insensitive scheme); returns `None` when absent, wrong-scheme, or empty.
- **`make_internal_token_authorizer(secret, *, header_name="X-Internal-Token")`**
  — builds a `(Request) -> bool` **predicate** for *detail gating*: deep
  `/health` answers shallow status to everyone and reveals the detail body only
  when the predicate is `True`. Fail-closed — an unset secret never authorizes.
- **`make_scrape_credential_guard(credential)`** — builds a `(Request) -> None`
  FastAPI **dependency** for `/metrics`: when *credential* is unset the route is
  network-gated only (no-op); when set, the request must present a matching
  `Authorization: Bearer` credential or receive `401` with a
  `WWW-Authenticate: Bearer` challenge. A deliberately long-lived static
  credential (maps to Prometheus `authorization` in `scrape_configs`); short-TTL
  tokens are not forced here.

**Backward compatibility:** purely additive — a new optional-`fastapi` submodule;
no existing import path or signature changes.

### Revocation-cache observability (Phase 7.x.2)

Metrics and structured logs for the `AuthEventStreamClient` (the SSE revocation
bridge consumers run as a best-effort cache accelerator), so operators can see
the live cache-invalidation path without ever exposing secrets.

- **New auth-group Prometheus metrics** (`observability` extra; only registered
  when `METRICS_ENABLED=true` and the `auth` group is on):
  - `auth_event_stream_connected` (gauge) — `1` while the SSE stream is
    connected, `0` once it drops.
  - `auth_event_stream_events_total{event_type,result}` (counter) — received
    frames by outcome: `delivered` (verified, dispatched to `on_event`),
    `dropped_sig_fail` (signature verification failed — a forged/unsigned frame,
    **not** dispatched, so it cannot evict cache entries), or `dropped_malformed`
    (undeserializable data).
  - `auth_event_stream_gap_total` (counter) — unresumable gap signals received;
    each forces a local revocation-cache flush via `on_gap`.
  - `auth_event_stream_reconnects_total` (counter) — disconnects that triggered
    a reconnect.
- **Logs:** connection established (logs the stream URL only — never the
  `X-Internal-Token` or signing key), gap-flush at `INFO`, malformed/forged
  frames at `WARNING`. Metric labels carry only the bounded `event_type` and a
  fixed `result`; no JTIs, payloads, or secrets are ever logged or labelled.
- **Best-effort / decoupled:** the `events` extra has no hard dependency on
  `observability`; when `prometheus-client` is absent metric emission is a
  silent no-op and the client behaves exactly as before.

**Backward compatibility:** purely additive — no API or signature changes; the
event-stream client works unchanged with or without the `observability` extra.

### Secret-file (`*_FILE`) source support (Phase 6.1)

`CommonSettings` now resolves the Docker/K8s `*_FILE` secret convention, so the
production overlay can source runtime secrets from mounted files (Docker secrets
/ SOPS / Vault agent / K8s) instead of inlining plaintext values into env files:

- **`_build_file_secret_source(settings_cls)`** — a settings source wired into
  `CommonSettings.settings_customise_sources`. For *any* declared field `FOO`,
  if the environment defines `FOO_FILE` pointing at a readable file, the file's
  stripped contents become the value of `FOO`. Field names are resolved from the
  concrete settings subclass, so every secret a service declares
  (`DB_PASSWORD_FILE`, `REDIS_PASSWORD_FILE`, `EVENT_SIGNING_KEY_FILE`, and any
  service-specific secret such as `PRIVATE_API_SECRET_FILE`,
  `SESSION_SECRET_FILE`, `TOKENS_ENCRYPTION_KEY_FILE`,
  `MEDIA_INTERNAL_SERVICE_TOKEN_FILE`, …) is covered with no explicit allowlist.
- **`_read_secret_file(path, field_name)`** — reads and strips the mounted file.
  Fail-closed: a `*_FILE` variable pointing at a missing file raises at settings
  construction (`<FIELD>_FILE points to a missing file`) rather than silently
  falling back to a plaintext value. File contents are never logged.
- **Source priority:** init kwargs > `*_FILE` secrets > `.env` > env vars >
  pydantic secrets-dir > Vault. A mounted secret file therefore overrides a
  plaintext value in `.env` or the process environment, while explicit
  constructor kwargs still win (so tests and programmatic overrides are
  unaffected).

**Backward compatibility:** purely additive — services that set no `*_FILE`
variables are unaffected; the new source returns nothing and the existing
init/dotenv/env/Vault chain is unchanged.

### Fixed

- **Duplicate `CommonSettings.ALLOW_INTERNAL_HTTP` field definition** (introduced
  in Phase 1.3) collapsed to a single declaration — it tripped a `mypy`
  `no-redef` error. Behaviour is unchanged (same field, same `False` default).
- **`SecurityHeadersSettings.ENVIRONMENT`** is now a read-only `@property` in the
  structural protocol instead of a mutable attribute, so concrete settings whose
  `ENVIRONMENT` is a `Literal[...]` subtype of `str` (e.g. `CommonSettings`)
  satisfy it without a `mypy` attribute-variance conflict. Read-only; no runtime
  or API change.
- **Test suite is `mypy`-clean across `auth_sdk_m8` *and* `tests`** (previously
  only the package was gated): added `None`/`Optional` narrowing for awaited
  background tasks and `deserialize()`/secret accessors, switched UUID-coercion
  tests to `UserModel.model_validate`, and `cast` the deliberately non-conforming
  backward-compat stubs to the settings protocol.

### Security

- **Dependency security floors** (clears `pip-audit`):
  - `cryptography>=48.0.1` (was `>=48.0.0`) — GHSA-537c-gmf6-5ccf.
  - Added a `starlette>=1.3.1` floor to the `fastapi` / `observability` / `all`
    extras — `fastapi` permits the vulnerable `>=0.46.0` transitively; excludes
    CVE-2026-54282 / CVE-2026-54283. (Minimum floor only, no upper pin.)

---

## [1.5.0] — 2026-06-17 · `/ping` reachable behind a prefix-routing proxy

Fixes liveness probing for any service mounted behind a prefix-routing reverse
proxy (e.g. Traefik). `1.4.0` mounted `/ping` only at the root, but such proxies
forward only `PathPrefix({API_PREFIX})`, so a root-only `/ping` 404s at the
gateway while `{prefix}/meta` resolves — observed across the compose examples
where every service carries an `API_PREFIX` (`/user`, `/media`, …).

- **`mount_service_meta` now dual-mounts `/ping`** (`controllers/meta.py`) — the
  root `/ping` is unchanged (direct container/sidecar probes stay
  prefix-independent), and when `prefix` is non-empty the route is **also**
  mounted at `{prefix}/ping` so it is reachable through the proxy, exactly like
  `{prefix}/meta`. The prefixed copy is `include_in_schema=False`, so the OpenAPI
  document still carries a single `ping` operation.

**Backward compatibility:** purely additive — the root `/ping` behaviour and the
`mount_service_meta` signature are unchanged; an empty `prefix` mounts the root
route only (no new path). Consumers on `fastapi-m8` and the issuer `fa-auth-m8`
pick up `{API_PREFIX}/ping` automatically on upgrade with no call-site change.

---

## [1.4.0] — 2026-06-16 · Standard `/meta` + `/ping` service routes

Adds the shared building blocks for the standard m8 service triad so clients can
assert compatibility (`/meta`) and orchestrators can probe liveness (`/ping`)
with an identical shape across the issuer and every consumer. auth-sdk-m8 owns
these because it is the only common dependency of both fa-auth-m8 (issuer) and
fastapi-m8 (consumer framework).

- **`ServiceMeta` / `ServiceContract`** (`schemas/meta.py`) — pure-Pydantic,
  minimal public identity: `service`, `version`, `api_version`, and a nested
  `contract` (`name`/`version`/`range`). Every field is non-empty
  (`min_length=1`). No FastAPI import, so non-web SDK users can build/validate
  meta without the `fastapi` extra.
- **`mount_service_meta(app, meta, *, prefix="")`** (`controllers/meta.py`,
  `[fastapi]` extra) — mounts `{prefix}/meta` (cacheable via `Cache-Control`,
  no dependency I/O) and a prefix-independent `/ping` liveness route
  (`{"status": "ok"}`). `meta` is a **required** argument: a service cannot
  mount the routes without supplying valid values (provide-or-fail at the call
  site; empty fields fail validation).

**Backward compatibility:** purely additive — new modules and a new optional
helper; no existing schema, route, or signature changes.

---

## [1.3.0] — 2026-06-13 · Optional `tenant_id` claim through the auth chain

Backward-compatible feature: a nullable `tenant_id` claim now flows through the shared token
schemas so consuming services can read `current_user.tenant_id`. The base of the M8 auth chain —
fa-auth issues it and fastapi-m8 forwards it untouched.

- **`UserPayloadData`** (`schemas/auth.py`, inherited by `TokenAccessData` and `TokenUserData`)
  gains `tenant_id: Optional[str] = None`. Kept a **string**, not `uuid.UUID`, so the claim stays
  JSON-serialisable through `model_dump()` → `jwt.encode`.
- **`UserModel`** (`schemas/user.py`) gains `tenant_id: Optional[uuid.UUID] = None`; Pydantic
  coerces the token's string claim to a `UUID` on construction.

**Backward compatibility:** the field is optional with a `None` default — old tokens parse
unchanged (absent claim → `None`), and old consumers ignore the extra claim. Only *exposing*
`UserModel.tenant_id` requires upgrading to 1.3.0.

---

## [1.2.1] — 2026-06-12 · Tiered security headers; HSTS/CSP express opt-in

`add_security_headers_middleware` now applies headers in three tiers instead of the previous
all-or-nothing production gate:

- **Always-on** (every environment, when `SECURITY_HEADERS_ENABLED` is `True`):
  `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY` — harmless everywhere.
- **Production-gated** (`ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE`):
  `Referrer-Policy`, `Permissions-Policy`.
- **Express opt-in only**: `Strict-Transport-Security` (new **`HSTS_ENABLED`**, default `False`)
  and `Content-Security-Policy` (new **`CONTENT_SECURITY_POLICY_ENABLED`**, default `False`).
  These browser-persisted headers are **no longer inferred from the production gate** and are
  **never emitted when `ENVIRONMENT == "local"`** even when opted in — preventing HSTS from
  poisoning the localhost HTTPS cache when a production-configured build is run locally. Otherwise
  they apply independently of `ENVIRONMENT` (a TLS-terminated `staging` stack can opt in).

**Behaviour change:** HSTS and CSP, which were emitted automatically in production in 1.1.0–1.2.0,
are now **off until explicitly enabled**. Set `HSTS_ENABLED=true` and/or
`CONTENT_SECURITY_POLICY_ENABLED=true` to restore them.

- **`CommonSettings`** gains `HSTS_ENABLED` and `CONTENT_SECURITY_POLICY_ENABLED` (both default
  `False`).
- README: added the **Response security headers** section documenting the three tiers, the
  opt-in rationale, and all settings.

---

## [1.2.0] — 2026-06-11 · fa-auth SSE bridge client (SA)

- **`auth_sdk_m8.events.AuthEventStreamClient`** — httpx-based SSE client for the fa-auth
  event-stream bridge (`GET /private/v1/events/stream`). Authenticates via `X-Internal-Token`
  (reuses `PRIVATE_API_SECRET`); auto-reconnects with jittered backoff; `Last-Event-ID` resume;
  verifies every `data` frame via the existing HMAC-SHA256 `deserialize`; fires `on_event` /
  `on_gap` callbacks; never raises into the host application. Install with `events` extra.
- **`SessionRevokedEvent`** added to `schemas/user_events.py` (`event_type="session.revoked"`,
  fields: `user_id`, optional `jti`). `UserDeletedEvent` is unchanged.
- **`derive_stream_url(introspection_url)`** helper — derives the SSE URL from
  `INTROSPECTION_URL` (strips `/jti-status`, appends `/events/stream`).
- **Production placeholder guard** — `CommonSettings._guard_production_placeholder_keys`
  validator rejects any key in `secret_keys` or `EVENT_SIGNING_KEY` that matches a
  well-known published dev/test value when `ENVIRONMENT=="production"` or
  `STRICT_PRODUCTION_MODE=True`.
- **Redis transport deprecated** — `EventBus`, `EventPublisher`, `EventSubscriber` now emit
  `DeprecationWarning` on construction; these classes will be removed in 2.0.0.
  `_signing.py` is exempt (the SSE bridge reuses it). `EVENT_SIGNING_*` config stays
  (reused by the stream).
- README reconciliation: corrected Prometheus metric names, documented new `events/` layout.

---

## [1.1.0] — 2026-06-10 · Shared response security-header layer (N2)

- **`auth_sdk_m8.security.headers`** — response hardening (HSTS, CSP, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) shared by every m8 FastAPI app:
  `add_security_headers_middleware(app, settings)`, `build_security_headers(settings)`, and the
  `SecurityHeadersSettings` protocol. Full set gated on `ENVIRONMENT == "production" or STRICT_PRODUCTION_MODE`;
  requires the `fastapi` extra. *(Superseded by the tiered model in 1.2.1.)*
- **`CommonSettings`** gains six header knobs (`SECURITY_HEADERS_ENABLED`, `HSTS_MAX_AGE`,
  `HSTS_INCLUDE_SUBDOMAINS`, `CONTENT_SECURITY_POLICY`, `REFERRER_POLICY`, `PERMISSIONS_POLICY`), moved
  up from `fastapi_m8.ConsumerServiceSettings`. Defaults unchanged — no migration needed.

---

## [1.0.0] — 2026-06-06 · Secure-by-default signing & binding (F1, F2, F3) · **BREAKING**

The most secure design is now the default; operators opt out via config.

- **F2 — RS256 is the default access-token algorithm.** `TOKEN_ALGORITHM` / `ACCESS_TOKEN_ALGORITHM`
  default to `RS256`; HS256 is now opt-in (`ACCESS_TOKEN_ALGORITHM=HS256` + `ACCESS_SECRET_KEY`).
  `REFRESH_TOKEN_ALGORITHM` stays `HS256` and is never seeded from `TOKEN_ALGORITHM`.
  `TokenValidationConfig.strict()` is algorithm-aware, defaulting to `["RS256"]`.
- **F1 — Strict `iss`/`aud` binding on by default.** `TOKEN_STRICT_VALIDATION` defaults `True`:
  `build_access_validator()` enforces issuer + audience and startup requires `TOKEN_ISSUER` /
  `TOKEN_AUDIENCE` (fail-closed at boot). Opt out with `TOKEN_STRICT_VALIDATION=false`.
- **F3 — Event-bus payloads HMAC-signed by default.** `EVENT_SIGNING_ENABLED` defaults `True` and
  requires `EVENT_SIGNING_KEY` at boot; `EventBus` / `EventPublisher` / `EventSubscriber` accept
  `signing_key` (+ `accept_unsigned`). New `auth_sdk_m8.redis_events._signing` (canonical-JSON
  HMAC-SHA256). Opt out with `EVENT_SIGNING_ENABLED=false`; stage rollout with
  `EVENT_SIGNING_ACCEPT_UNSIGNED=true` (forged signatures still rejected).

See the README "Secure-by-default (1.0.0)" section for the full migration guide.

---

## [0.7.3] — 2026-06-06 · Production docs opt-in (`SERVE_DOCS_IN_PRODUCTION`)

- **`SERVE_DOCS_IN_PRODUCTION`** (default `False`) lifts the production docs gate so `effective_set_*`
  follow the raw `SET_*` flags. `check_config_health` always warns while it is on (never fatal, even
  under strict mode); leaving `SET_DOCS`/`SET_OPEN_API` on in production without it still warns (fatal
  under strict).

---

## [0.7.2] — 2026-06-06 · Docs/OpenAPI gated off in production by default (F5)

- Computed `effective_set_open_api` / `effective_set_docs` / `effective_set_redoc` = raw `SET_*` **and
  not** production (`ENVIRONMENT == "production"` or `STRICT_PRODUCTION_MODE`). Raw `SET_*` defaults
  unchanged (`True`). `check_config_health` typed against structural `Protocol`s.

---

## [0.7.1] — 2026-06-03 · Secure-by-default revocation + lazy Redis import

- **`ACCESS_REVOCATION_FAILURE_MODE` default `fail_open` → `fail_closed`** — outages that prevent
  verifying revocation now return HTTP 503 instead of accepting a possibly-revoked token.
- **Lazy `redis` import** in `security/blacklist.py` (`TYPE_CHECKING` only) so `import
  auth_sdk_m8.security` works without the `redis` package.

---

## [0.7.0] — 2026-05-26 · REDIS_* optional; role-aware requires_redis · **BREAKING**

- **`REDIS_*` fields now optional** (`None` default) — consumers need no Redis creds; setting them
  raises under `extra="forbid"`.
- **`requires_redis` is role-aware** — `True` only for `AUTH_SERVICE_ROLE=issuer` with `TOKEN_MODE` ≠
  `stateless`.
- **`ConsumerAuthMixin`** (`core/consumer.py`) — adds `INTROSPECTION_URL` and `PRIVATE_API_SECRET`,
  both required when `TOKEN_MODE` is `stateful`/`hybrid`.
- **`_enforce_redis_for_issuers`** — issuers in hybrid/stateful mode must set all four `REDIS_*` fields.

---

## [0.6.19] — 2026-06-02 · Security regression tests and cross-service contract

- Algorithm-pinning / malformed-token regression tests (`alg: none`, HS256↔RS256 confusion, missing
  `sub`/`jti`/`exp`, future `nbf`, clock-skew leeway) and a cross-service JWT contract test against the
  `auth_user_service` claim structure.

---

## [0.6.18] — 2026-06-02 · Production boundary enforcement + mypy CI gate

- `check_config_health` warns (fatal under `STRICT_PRODUCTION_MODE`) when `ENVIRONMENT=production` and
  `TOKEN_ISSUER` / `TOKEN_AUDIENCE` are unset.
- mypy type-checking CI job on Python 3.14.

---

## [0.6.17] — 2026-06-01 · Email normalisation helper

- **`utils/email.py` `normalize_email()`** (strip + lowercase), exported from `auth_sdk_m8.utils`.
- **`UserModel.normalise_email`** before-validator canonicalises `email` on construction.

---

## [0.6.14] — 2026-05-23 · Remove STATIC/TEMPLATES paths; unify secret-key regex · **BREAKING**

- Removed `STATIC_BASE_PATH` / `TEMPLATES_BASE_PATH` from `CommonSettings`.
- `SECRET_KEY_REGEX` aligned with `PASSWORD_REGEX` — requires ≥ 1 non-alphanumeric char (min 32).

---

## [0.6.13] — 2026-05-22 · Chrome extension OAuth support

- **`OAUTH_ALLOWED_REDIRECT_SCHEMES`** (default `["chrome-extension://"]`; `http(s)://` hard-rejected),
  **`OAUTH_ALLOWED_REDIRECT_PREFIXES`** (URI-aware allowlist; empty = open public-client model),
  **`CORS_ALLOWED_ORIGIN_SCHEMES`**.
- **`auth_code_exchange_total`** counter (result: `success | expired_or_invalid | pkce_failed |
  redis_unavailable`).
- Removed **`EXTENSION_ID`** — the backend does not bind to a specific extension.

---

## [0.6.12] — 2026-05-20 · Python 3.13/3.14, Redis mTLS, rate-limit health checks

- Python 3.13/3.14 support; CI matrix / security (`bandit`) / lint hardening; Dependabot.
- **Auth degradation policy** — `AUTH_STRICT_MODE`, `REFRESH_VALIDATION_FAILURE_MODE`,
  `SESSION_WRITE_FAILURE_MODE`, `RATE_LIMIT_FAILURE_MODE`, `ACCESS_REVOCATION_FAILURE_MODE`, and
  `effective_failure_mode(control)`.
- New Prometheus metrics: `auth_revocation_failure_total`, `auth_degraded_decision_total`,
  `auth_redis_circuit_breaker_open`, `auth_degradation_mode_active`,
  `auth_session_integrity_denial_total`.
- **`REFRESH_SECRET_KEY_OLD`** zero-downtime refresh-key rotation (expired tokens never retried; warns
  on old-key use); `RefreshTokenPolicy` gains `old_secrets`.
- Configurable rate limits (`LOGIN_/REFRESH_RATE_LIMIT_REQUESTS` and `_WINDOW_MINUTES`) with bounds +
  `_check_rate_limit_config()` startup warning (skipped in stateless).
- Redis TLS/mTLS: `REDIS_SSL`, `REDIS_SSL_CA` (required when SSL on), `REDIS_SSL_CERT` / `REDIS_SSL_KEY`
  (XOR), all validated at startup.
- **Security:** `_sync_token_algorithms` asserts `REFRESH_TOKEN_ALGORITHM` stays `HS256`.

---

## [0.6.6] — 2026-05-17 · Test quality and coverage

- `_vault_source` / `_build_vault_source` accept the optional `_settings` arg pydantic-settings passes;
  restored 100% branch coverage.

---

## [0.6.5] — 2026-05-15 · Vault injection classmethod fix

- `CommonSettings.settings_customise_sources` overridden as a proper `@classmethod` so Vault injection
  activates under pydantic-settings 2.x; `_build_vault_source` helper extracted. The standalone
  `settings_customise_sources` function is retained but deprecated.

---

## [0.6.4] — 2026-05-14 · RS256/ES256 round-trip tests

- Added `tests/test_asymmetric_tokens.py`; test-only release (no API changes).

---

## [0.6.3] — 2026-05-14 · `STRICT_PRODUCTION_MODE`

- **`STRICT_PRODUCTION_MODE`** (default `False`) escalates docs-in-production and issuer-with-`JWKS_URI`
  warnings to fatal, and adds fatal checks for wildcard `ALLOWED_ORIGINS` and `SESSION_COOKIE_SECURE=false`
  outside `ENVIRONMENT=local`.

---

## [0.6.2] — 2026-05-14 · Production deployment enforcement

- `check_config_health`: `localhost`/`127.0.0.1` in `ALLOWED_ORIGINS` (production) → fatal; docs-in-prod
  → warning; `consumer` + `stateless` + `DB_HOST` → warning.

---

## [0.6.1] — 2026-05-14 · Key-strength validation, JWKS hardening, `AUTH_SERVICE_ROLE`

- **`_assert_key_strength` / `_validate_key_strength`** — RS256 ≥ 2048-bit, ES256 P-256 enforced at
  startup for private and public keys.
- **`JwksKeyResolver` hardening** — throttled fetch (one per 10 s, lock-serialised), negative cache, and
  stale-cache fallback.
- **`AUTH_SERVICE_ROLE`** (`issuer` / `consumer`) with role-aware key checks in `check_config_health`.

---

## [0.6.0] — 2026-05-14 · Cleanup and foundation for 0.6.x

- Removed `UUIDChar`; fixed RS256 key injection in the example docker-compose; added a JWKS consumer
  example.

---

## [0.5.x] — 2026-05-14 · **Breaking: file-backed PEM loading**

- `ACCESS_PRIVATE_KEY` / `ACCESS_PUBLIC_KEY` removed as env fields → read-only properties; only
  `ACCESS_PRIVATE_KEY_FILE` / `ACCESS_PUBLIC_KEY_FILE` paths accepted. `check_config_health` warns on a
  private key alongside `JWKS_URI`.

---

## [0.4.x] — 2026-05-09 · JWKS resolver, validator factory, startup health checks

- **`JwksKeyResolver`**, **`build_access_validator(settings)`**, **`AccessTokenBlacklist`**,
  **`check_config_health(settings, logger)`**; added `TOKEN_ISSUER`, `TOKEN_AUDIENCE`, `ACCESS_KEY_ID`,
  `JWKS_URI`, `JWKS_CACHE_TTL_SECONDS`; `ConfigurationError`. Removed non-auth schema types.

---

## [0.3.x] — 2026-05-07 · Per-token-type algorithms + asymmetric key fields

- **`ACCESS_TOKEN_ALGORITHM`** / **`REFRESH_TOKEN_ALGORITHM`** (with `TOKEN_ALGORITHM` fallback);
  **`TOKEN_MODE`**; `_validate_key_material`; `ACCESS_SECRET_KEY` optional (HS256 only).

---

## [0.2.x] — 2026-05-06 · Refresh token rotation + validation hooks + PostgreSQL

- **`RefreshTokenPolicy`**, **`RefreshTokenStore`** / **`ValidationHooks`** protocols, `ES256`,
  PostgreSQL support (`parse_integrity_error`), `TokenValidator` optional `key_resolver`.

---

## [0.1.x] — 2026-05-01 · Initial release

- Core schemas (`TokenUserData`, `TokenAccessData`, `TokenSecret`, `UserModel`, `SessionModel`),
  `CommonSettings`, `find_dotenv`, `ValidationConstants`, `TokenValidator` / `TokenPolicy`,
  `ComSecurityHelper`, `EventBus` / `EventPublisher` / `EventSubscriber`, `BaseController`,
  `TimestampMixin`, `parse_integrity_error`, `parse_pydantic_errors`.
