# Security — auth-sdk-m8

## Trust model

`auth-sdk-m8` is a **verification library**. It owns the cryptographic and configuration
primitives; it does not own network controls, secret storage, or key rotation procedures.

**What this library provides:**

- Token validation — signature, expiry, algorithm, `iss`/`aud` claims, JTI (JWT ID) revocation check.
- Startup config health checks (`check_config_health`) — fatal misconfig blocks boot before the
  first request.
- App-layer access guards — `make_internal_token_authorizer` (detail-gating predicate for deep
  `/health`), `make_scrape_credential_guard` (hard gate for `/metrics`), and
  `make_consumer_authorizer` (per-consumer scope enforcement for `/private/*`). These guards hold
  regardless of which reverse proxy is in front.
- Per-consumer credential verification (`ConsumerCredentialRegistry`) — salted SHA-256
  (Secure Hash Algorithm) digests, constant-time comparison, deny-by-default scope model. One
  client id may hold up to two digests (the current secret and the next one), so a rotation needs
  no refusal window; every check compares against both slots and never stops at the first match.
- Response security headers — `add_security_headers_middleware` attaches hardening headers at the
  ASGI (Asynchronous Server Gateway Interface) layer so they apply even to errors raised before a
  route handler.

**What this library does not own:**

- Network-layer controls (TLS termination, firewall rules, Traefik/nginx routing). These are the
  deployer's responsibility; guards here are the primary control, proxy hiding is defense-in-depth.
- Secret storage. Secrets are loaded from env files, `_FILE` mounts, Docker secrets, or Vault
  through `CommonSettings.settings_customise_sources` — the library reads them, it does not store them.
- Key generation or rotation procedures. See the rotation playbooks below for the correct steps.
- Rate limiting at the infrastructure layer or per-IP (Internet Protocol)/per-user network throttling.

---

## Service identity and mTLS (multi-host deployments)

### Single-host baseline

On a single trusted Docker host all services share the same Docker network
(`app_net`). Traffic between the auth service and its consumers never leaves the
host kernel, so plain `http://` on container-DNS names (`http://auth_user_service:8000`)
is acceptable. `check_config_health` (item 1.3) **warns in production** when it
detects an `http://` URL in `JWKS_URI` / `INTROSPECTION_URL` and the environment
is not explicitly opted in; set `ALLOW_INTERNAL_HTTP=true` in
`auth.env.production.example` to acknowledge the single-host trust.

The app-layer guards (`make_internal_token_authorizer`, `make_consumer_authorizer`,
`make_scrape_credential_guard`) are the **primary** access control regardless of
deployment topology. They hold even if the proxy is misconfigured or absent.

### Multi-host: when mTLS is the right control

When services run on different physical or virtual hosts — separate VMs, a
Kubernetes cluster, a Docker Swarm with multiple nodes — the Docker network no
longer provides host-kernel isolation. In this case **mTLS (mutual TLS) is the
correct network-layer control**, not a blanket internal-HTTPS mandate on a
single-host cluster.

mTLS provides:

- **Service identity** — both sides present a certificate; a rogue process cannot
  impersonate a peer without a valid cert signed by the shared CA (Certificate Authority).
- **Encryption in transit** — traffic between hosts is encrypted even before the
  app-layer token check.
- **No shared secret** — the identity proof is asymmetric; rotating one service's
  cert does not require touching others.

### Traefik mTLS configuration (reference)

The following applies to the `hardened_m8` / `hardened_ui_m8` file-provider
pattern (socketless Traefik, `dynamic_conf.yml`). Adapt paths to your CA and
certificate layout.

#### Step 1 — generate a private CA and per-service certs

```bash
# CA (Certificate Authority) — keep the key offline or in Vault.
# CN = Common Name (the certificate subject identifier).
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
    -subj "/CN=m8-internal-ca" -out ca.crt

# Per-service cert (repeat for each service: auth, fastapi, media)
openssl genrsa -out auth.key 2048
openssl req -new -key auth.key -subj "/CN=auth_user_service" -out auth.csr
openssl x509 -req -in auth.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -days 365 -sha256 -out auth.crt
```

#### Step 2 — configure Traefik internal entrypoint with mTLS

`traefik/traefik.yml`:

```yaml
entryPoints:
  internal:
    address: ":9000"
    http:
      tls:
        options: internal-mtls

tls:
  options:
    internal-mtls:
      minVersion: VersionTLS13
      clientAuth:
        caFiles:
          - /certs/ca.crt
        clientAuthType: RequireAndVerifyClientCert
```

#### Step 3 — configure router + service in the file provider

`traefik/dynamic_conf.yml`:

```yaml
http:
  routers:
    auth-private:
      rule: "PathPrefix(`/user/private`)"
      entryPoints: [internal]
      service: auth-service
      tls:
        options: internal-mtls

  services:
    auth-service:
      loadBalancer:
        servers:
          - url: "http://auth_user_service:8000"
```

#### Step 4 — mount certs in the service container

`docker-compose.production.yml`:

```yaml
services:
  fastapi_full:               # the consumer
    volumes:
      - ./certs/fastapi.crt:/certs/client.crt:ro
      - ./certs/fastapi.key:/certs/client.key:ro
      - ./certs/ca.crt:/certs/ca.crt:ro
    environment:
      REQUESTS_CA_BUNDLE: /certs/ca.crt
      # if the HTTP client library reads explicit paths:
      # CLIENT_CERT_FILE: /certs/client.crt
      # CLIENT_KEY_FILE:  /certs/client.key
```

#### Optional — client-cert verification at the proxy

For the `/user/private/*` internal entrypoint the `RequireAndVerifyClientCert`
auth type above already enforces mutual auth. For routes that must remain
accessible to non-mTLS callers (e.g. the public `/user/ping` liveness check),
use the `NoClientCert` client-auth type on the public entrypoint and reserve
`RequireAndVerifyClientCert` for the internal one.

### Migration path: token + mTLS as defense-in-depth

During a rollout period, run **both** controls: keep the existing
`X-Internal-Token` / `X-Internal-Client` app-layer check **and** add mTLS at the
proxy. This layering means:

1. If mTLS is misconfigured or cert rotation lapses, the token check still
   blocks unauthenticated callers.
2. If an app-layer token leaks over an unencrypted channel, mTLS encrypts the
   transport so the leak does not happen in the first place.

The shared `PRIVATE_API_SECRET` **bare-token** model (one secret presented as a
lone `X-Internal-Token`, no consumer id) has been **retired** from the SDK: the
internal-auth providers (`auth_sdk_m8.security.internal_auth`) and the
`AuthEventStreamClient` now require a per-consumer credential
(`X-Internal-Client` + `X-Internal-Token`) or a short-TTL service token (item
9.1). `PRIVATE_API_SECRET` lives on only as the *value* of a consumer's
per-consumer bootstrap secret. Do not remove the app-layer guard — it is the
**primary** control; mTLS is defense-in-depth.

### Service-mesh alternative

If you are running in Kubernetes or a service mesh (Istio, Linkerd, Consul
Connect), delegate mTLS to the mesh's sidecar/CNI (Container Network Interface) instead of configuring it at
the Traefik level. The app-layer token guards remain unchanged regardless of
which network layer provides mTLS.

---

## Secret inventory

| Secret | Held by | Blast radius if leaked | Rotation priority |
| --- | --- | --- | --- |
| `ACCESS_SECRET_KEY` (HS256) | issuer | Any holder can forge valid access tokens | **Immediate** |
| RSA (Rivest–Shamir–Adleman)/EC private key (`ACCESS_PRIVATE_KEY_FILE`) | issuer only (never consumers) | Any holder can forge access tokens and sign a rogue JWKS | **Immediate** |
| `REFRESH_SECRET_KEY` | issuer | Any holder can forge refresh tokens, bypassing rotation | **Immediate** |
| `REFRESH_SECRET_KEY_OLD` | issuer (rotation window only) | Same as `REFRESH_SECRET_KEY` while set | **Remove after rotation window expires** |
| `EVENT_SIGNING_KEY` | issuer + all consumers | Forged event frames — malicious session-revoked / user-deleted delivery can corrupt revocation caches | **Immediate; rotate all services together** |
| `PRIVATE_API_SECRET` (per-consumer bootstrap value) | issuer + the owning consumer | A leaked value lets that one consumer's `/private/*` calls (JTI-status, event-stream) be impersonated; the bare-token shared model is retired | **Immediate for the affected consumer; per-consumer credentials (9.1) keep the blast radius to one consumer** |
| `DB_PASSWORD` | issuer | Direct read/write access to the user, session, auth-code, and API-key tables | **Immediate** |
| `REDIS_PASSWORD` / per-ACL (Access Control List)-user password | issuer (and media-service if bundled) | Session and refresh-token store; JTI blacklist reads and writes | **Immediate** |
| `METRICS_SCRAPE_CREDENTIAL` | per-service, Prometheus scraper | Unauthorised metrics reads | Rotate promptly |
| Per-consumer credential (`ConsumerCredential`) | issuer credential map | A leaked credential can call the scoped `/private/*` operation it was granted | Rotate the individual credential; no fleet-wide impact |

---

## Incident response

### Leaked access-token signing key (`ACCESS_SECRET_KEY` or `ACCESS_PRIVATE_KEY_FILE`)

1. **Detection** — unusual API activity, unfamiliar JWTs in logs, or an external report.
2. **Containment** — generate a new key immediately (RSA: `openssl genrsa`; HS256: a new 32+ char
   random string). Deploy the issuer with the new key.
3. **Session wipe** — invalidate all active sessions: in Redis, delete `rt:*`, `oauth_session:*`,
   `auth_code:*`, and `jwt:blacklist:*`; or wipe the refresh-token and session tables in the DB.
   All users must re-authenticate.
4. **RS256/ES256 consumers** — no restart and no wait for `JWKS_CACHE_TTL_SECONDS` is required.
   If the issuer opens a dual-key overlap window (`ACCESS_PUBLIC_KEY_OLD_FILE` /
   `ACCESS_KEY_ID_OLD` — see the issuer's own `SECURITY.md`), the resolver caches both published
   keys and old tokens keep verifying until the window closes. Absent an overlap window, the next
   signature verification against the leaked key fails under its still-cached `kid`; that failure
   triggers one throttled refresh-and-retry (bounded by the resolver's `_MIN_REFRESH_INTERVAL`),
   so consumers pick up the new key within one refresh interval rather than one full TTL.
5. **Validation** — issue a new access token and confirm it is accepted; attempt to validate a
   token signed with the old key — it must be rejected with `InvalidToken`.

### Leaked refresh signing key (`REFRESH_SECRET_KEY`)

1. **Containment** — generate a new key. Use the zero-downtime path: set the new key as
   `REFRESH_SECRET_KEY` and move the old key to `REFRESH_SECRET_KEY_OLD`. Deploy.
2. **Window** — `REFRESH_SECRET_KEY_OLD` lets existing refresh tokens survive until they expire
   (after `REFRESH_TOKEN_EXPIRE_MINUTES`). Once the window closes, remove `REFRESH_SECRET_KEY_OLD`
   and redeploy.
3. **Forced wipe** — if you cannot wait for natural expiry, wipe `rt:*` in Redis (same as above).
   All active refresh tokens are then invalid and users must re-login.
4. **Validation** — issue a new refresh token; confirm the old key no longer signs valid tokens.

### Leaked event-signing key (`EVENT_SIGNING_KEY`)

1. **Impact** — an attacker can forge `session-revoked` / `user-deleted` SSE (Server-Sent Events) frames, causing
   consumers to incorrectly flush their revocation caches (false logouts) or suppress legitimate
   revocation events (tokens appear valid longer than they are). Token issuance is unaffected.
2. **Rollout window** — set `EVENT_SIGNING_ACCEPT_UNSIGNED=true` on consumers and
   `EVENT_SIGNING_ENABLED=false` on the publisher; distribute the new `EVENT_SIGNING_KEY` to
   every service; re-enable signing; flip `EVENT_SIGNING_ACCEPT_UNSIGNED` back to `false`.
3. **Verification** — the `auth_event_stream_events_total{result="dropped_sig_fail"}` metric
   should reach zero once every publisher is signing with the new key.

### Leaked `PRIVATE_API_SECRET` (per-consumer bootstrap value)

1. **Impact** — the leaked value is one consumer's bootstrap secret: a holder can impersonate that
   consumer's `/private/*` calls (JTI-status introspection and the event-stream) within the scopes
   it was granted. They cannot forge tokens or read the database directly. The bare-token shared
   model — one secret presented as a lone `X-Internal-Token` — is retired, so the blast radius is the
   single owning consumer, not the fleet.
2. **Containment** — rotate that consumer's credential in the issuer's `ConsumerCredentialRegistry`
   (`PRIVATE_API_CONSUMERS`) and the consumer's own config; redeploy the affected pair. Other
   consumers are untouched.
3. **Longer-term hardening** — move the consumer to short-TTL service tokens (exchange the bootstrap
   credential at `/private/v1/service-token`); rotation then comes from the short TTL rather than a
   manual credential swap.

### Leaked database password (`DB_PASSWORD`)

1. **Containment** — change the DB password immediately; redeploy the issuer with the new
   credential.
2. **Audit** — review database audit logs for unauthorized reads/writes to the `user`, `session`,
   `auth_code`, `refresh_token`, and `api_key` tables. If write access was exploited, treat all
   active sessions and issued tokens as potentially compromised and follow the signing-key rotation
   playbook above.

### Leaked Redis password / ACL credential

1. **Containment** — change the ACL user password (`ACL SETUSER auth on >newpassword …`) and
   redeploy.
2. **Audit** — an attacker with Redis write access can modify `rt:*` (refresh-token allowlist),
   `jwt:blacklist:*` (JTI blacklist), and `oauth_session:*` (auth-code sessions). Treat all active
   sessions as potentially compromised; wipe the relevant key prefixes and force re-authentication.
3. **Key-prefix isolation** — the scoped ACL (Phase 6.x.1) limits the Redis user to exactly the
   prefixes the auth service uses. An attacker who only reads/writes those prefixes cannot pivot to
   other Redis namespaces.

### Leaked per-consumer credential (`ConsumerCredential`)

1. **Scope** — the leaked credential can call only the scopes it was granted (e.g.
   `ConsumerScope.INTROSPECTION`). It cannot forge tokens or access other consumers' operations.
2. **Containment** — remove the entry from `ConsumerCredentialRegistry` and deploy a new
   credential for the affected consumer. No other consumer is affected.

### Rotating a per-consumer credential with no refusal window

Planned rotation uses the two-digest overlap (`MAX_DIGESTS_PER_CLIENT = 2`, since 3.3.0). The
verifier's configuration lists one encoded digest or a list of two for a client id;
`ConsumerCredential.from_encoded` refuses a third digest or a repeated one at load, and the
registry still refuses a duplicate client id.

1. Generate the new secret and its `sha256$<salt>$<digest>` encoding.
2. List the new digest beside the old one for that client id, and restart the verifier. Both
   secrets now authenticate.
3. Switch the consumer to the new secret.
4. Remove the old digest, and restart the verifier again.

`ConsumerCredentialRegistry.overlapping_client_ids` names the ids that still hold two digests, so
a verifier can report an overlap left in place. After a **leak**, do not overlap: replace the
digest outright (above), because the leaked secret would stay valid for the whole overlap.

Timing: every `verify_secret` call runs exactly two hash-and-compare operations, whether the id
holds one digest (the second slot is padded and its result discarded), two digests, or is unknown
(the throwaway credential), so timing reveals neither which slot matched nor whether an overlap is
held.

---

## Reporting a vulnerability

Report security vulnerabilities privately through GitHub's **Security** tab on this repository —
**"Report a vulnerability"** — which opens a private security advisory visible only to the
maintainers. Do not open a public GitHub issue for vulnerabilities. Expected response within 48 h.
