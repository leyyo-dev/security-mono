<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
                                                ░██   ░██
                                                      ░██
 ░███████  ░███████  ░███████ ░██    ░██░██░████░██░████████░██    ░██
░██       ░██    ░██░██    ░██░██    ░██░███    ░██   ░██   ░██    ░██
 ░███████ ░█████████░██       ░██    ░██░██     ░██   ░██   ░██    ░██
       ░██░██       ░██    ░██░██   ░███░██     ░██   ░██   ░██   ░███
 ░███████  ░███████  ░███████  ░█████░██░██     ░██    ░████ ░█████░██
                                                                   ░██
                                                             ░███████

  ░██                    ░██
                         ░██
  ░██░██    ░██    ░██░████████
  ░██░██    ░██    ░██   ░██
  ░██ ░██  ░████  ░██    ░██
  ░██  ░██░██ ░██░██     ░██
  ░██   ░███   ░███       ░████
  ░██
░███
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 security
🟩 auth
🟩 authentication
🟩 jwt
🟩 jwks
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security-jwt

Verifies the JWT of the caller for `@Authenticate` of `@leyyo/security`, with `jose`
(re-exported as `jose`). The security decorators (`@Authenticate`, `@CheckIssuer`,
`@CheckAudience`, `@RequireScope`, `@HasGroup`, ...) come from `@leyyo/security`; this package
only gives `@Authenticate` its `jwt` scheme.

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-jwt @leyyo/http
# for SECURITY_JWT_JWKS_URL: one provider of the http-client area
npm install @leyyo/http-fetch
```

**Behaviour change (2026-12-02, common-1660):** `SECURITY_JWT_JWKS_URL` must be `https://` off
loopback, in every environment; an `http://` key set elsewhere fails the first verification with
`leyyo.security.jwt.insecure-jwks-url` (security-t225). A key set fetched in plain text can be
swapped on the way, and then anyone can sign tokens, so it has no `insecure` exception; only a local
identity provider on `localhost`, `127.0.0.1` or `::1` may stay `http://`. Fix: give the `https://`
address of the identity provider's key set.

**Breaking (2026-11-16):** the key set of `SECURITY_JWT_JWKS_URL` is fetched with `HttpClient` of
`@leyyo/http` (a peer dependency now), never with `fetch` itself (the leyyo `htp.2.2` rule; security-t144). An
application that verifies against a key set installs `@leyyo/http` and one provider package and
attaches the provider once at startup:

```ts
import { FetchProvider } from '@leyyo/http-fetch'; // or -axios, -undici, -got, -ky, -superagent

FetchProvider.create().attach();
```

Without one, a verification against the key set fails with the `DeveloperError`
`leyyo.core.provider.missing` (its `fix` names the setup), never with a 503 (security-t144). The request sends no
token, no correlation id and no baggage; `SECURITY_JWT_JWKS_TIMEOUT_MS` still limits it, and the
cache, the stale period, the back-off and the 503 of `KeySetUnavailableError` stay as below. A
service that verifies with a secret (HS256) still installs `@leyyo/http`, but attaches no provider.

The application attaches the provider of the `security` area once at startup, before handlers are
compiled; nothing is set on import:

```ts
import { JwtSecurityProvider } from '@leyyo/security-jwt';

JwtSecurityProvider.create()
  .jwt({ issuers: ['https://id.leyyo.dev'], audiences: ['orders'] }) // over SECURITY_JWT_*
  .security({ defaultSchemes: ['jwt'] }) // the schemes of a bare @Authenticate()
  .attach();
```

`JwtSecurityProvider` answers `@Authenticate` with the `jwt` scheme and keeps the defaults of
`SecurityProvider` of `@leyyo/security` for the other decorators; `native` is jose. The provider of
an IAM product extends it, overrides `loadPermissions` and the other answers of its IAM, and adds
its own setup method by extending `JwtSecuritySetup` (see the README of `@leyyo/security`).

```ts
@Controller()
@Authenticate()
class OrderController {
  @Get('/orders')
  @HasPermission('orders:see')
  list(): Order[] {
    caller.userId; // the `sub` claim, personal data: masked in logs
  }
}
```

A call with a verified `Authorization: Bearer <token>` gets:

| Where              | What                                                       |
| ------------------ | ---------------------------------------------------------- |
| `AUTH_SCHEME`      | `jwt`                                                      |
| `AUTH_CLAIMS`      | every claim of the token                                   |
| `AUTH_TOKEN`       | the token itself, to pass it on; a secret                  |
| `GROUPS`           | only when `SECURITY_JWT_GROUPS_CLAIM` names a claim        |
| `caller.userId`    | `sub`                                                      |
| `caller.clientId`  | `azp`, else `client_id`                                    |
| `caller.sessionId` | `sid`                                                      |
| `caller.actorId`   | `act.sub` (RFC 8693): who acts for the user, personal data |
| `caller.tenantId`  | only when `SECURITY_JWT_TENANT_CLAIM` names a claim        |

Every verified token writes all of them: a claim the token lacks clears the field, so a renewed
token (a second `auth` message of a WebSocket connection, verified in the context of the first)
never keeps the session, the actor, the user, the client or the groups of the token before it
(security-t219).

Always on, no setting turns them off: the signature by a key of the key set (by `kid`; `jku`,
`x5u` and `x5c` are never followed) or the secret, never `alg: none`; `exp` required; `exp`,
`nbf` and `iat` within the clock tolerance; `typ` one of `SECURITY_JWT_TYPES`; unknown `crit`
headers refused. A provider built on it
overrides `isSessionRevoked(sid)` and `isTokenRevoked(jti)` (both `false` by default) to refuse
ended sessions and revoked or used tokens with `TokenRevokedError` (401). The sessions and tokens
a central application revokes through the hub are refused without any override
(`SECURITY_CAN_REVOKE_FROM_HUB`, "Revocations from the center" of `@leyyo/security`; security-t430).

A call without the header gets 401. Every 401 of `@Authenticate` asks with `WWW-Authenticate:
Bearer` (RFC 6750 3), among the challenges of the other schemes it tried. A token that cannot be accepted fails the call with its own
error, all 401: `TokenExpiredError` (the front end refreshes and calls again) or
`TokenInvalidError` (malformed, a wrong signature, `iss`, `aud`, `nbf` or the client). A key set
that cannot be fetched or read (a status other than 200, no JSON, no key set, a network error,
the time limit) is a `KeySetUnavailableError` (a `ServiceUnavailableError`, 503), never the
token's fault (security-t158, security-t161).

The key set is kept: it is fetched again after `SECURITY_JWT_JWKS_CACHE_MAX_AGE_MS`, and at once
(at most every 30 seconds) for a token with an unknown `kid` (a key rotation). While fetching it
fails (the identity provider is down), the last good set is still used for
`SECURITY_JWT_JWKS_STALE_MAX_AGE_MS` more, failed fetches back off (1 second, doubling up to 60,
±20 % so the pods do not all fetch again at once), and only one fetch runs at a time. While the last
good set is usable, a verification waits at most 500 ms for a refresh, counted from its start (since
2026-12-24; before, up to `SECURITY_JWT_JWKS_TIMEOUT_MS`, all of them together while the identity
provider hung; security-t304); the fetch goes on and its failure is logged once. A token whose
`kid` the kept set lacks waits for a fetch that is under way, also within the 30 seconds, since it
may bring the key (2026-12-25; before, 401; security-t320). Past the
stale period, or with no set fetched yet, a token fails with 503; so does a token whose `kid` the
kept set lacks while the set cannot be fetched again (a new key of a rotation during the outage),
since the key may well be valid: the client tries again instead of signing in anew. Permissions come from IAM through
`@LoadPermissions`, never from the token (security-t232).

## Only from the header

The token is read only from the header of the request (`SECURITY_JWT_HEADER`), never from the
query: a token in a URL ends up in access logs, proxy logs, browser history and `Referer`
headers (security-t147). `@leyyo/caller` never takes a credential header from its query stand-in
(`?--authorization=`), and this package does not read the query at all, also for another header
name; no setting turns it on (security-t147).

A WebSocket client (a browser cannot set headers on the upgrade) authenticates with its first
message after the upgrade, never with a token in the URL (security-t152): `{ type: 'auth', data: { authorization:
'Bearer ...' } }` of `@leyyo/websocket` sets the header for the next messages of the connection,
and each message with `@Authenticate` verifies it. Leave `@Authenticate` off `@OnConnect` for
such clients: the upgrade carries no token, so it would refuse the connection.

## Tokens in tests

`jwtTesting.token(claims, options)` of `@leyyo/security-jwt/testing` makes a token the attached
provider accepts, in one line: signed with `SECURITY_JWT_SECRET`, with the first of the issuers
and audiences, the first accepted `typ` (`at+jwt`), `sub` `test-user` unless the claims name one,
valid for five minutes (`expiresIn`, `issuer`, `audience` change them; nvl-1036, security-t295):

```ts
import { jwtTesting } from '@leyyo/security-jwt/testing';

const reply = await app().inject({
  method: 'POST',
  path: '/orders/o-1/confirm',
  headers: { authorization: `Bearer ${await jwtTesting.token({ roles: ['manager'] })}` },
});
```

It runs only in `test`, `development` and on a developer machine
(`leyyo.security-jwt.testing.outside-tests`), needs an attached JWT provider
(`leyyo.security-jwt.testing.no-provider`) and one that verifies with a secret: a provider that
checks the key set of an identity provider takes no token a test signs
(`leyyo.security-jwt.testing.no-secret`, security-t296); test its roles with the stand-in of
`@leyyo/security/testing` instead.

## Settings

Lists are separated by `;`. The key comes from `SECURITY_JWT_JWKS_URL` or, for HS256,
`SECURITY_JWT_SECRET`; without either, the first verification is a `DeveloperError`
(`leyyo.security.jwt.no-key`; the caller gets the hidden 500 of every developer error, the log
names the keys). `SECURITY_JWT_*` is read once, when the config loads: a value written to
`process.env` after that is never seen, so a key known only later goes into code instead
(`.jwt({ secret })`, `.jwt({ jwksUrl })`). `SECURITY_JWT_ISSUERS` and `SECURITY_JWT_AUDIENCES` are required:
empty, any issuer and any audience would be accepted (a token made for another service, or by
another issuer), so outside a local run (`IS_LOCAL=true`) the first verification is a
`ConfigValueError` naming the key; so is a `SECURITY_JWT_SECRET` shorter than 32 bytes, and a
`SECURITY_JWT_ALGORITHMS` that does not fit the key: an HMAC (`HS*`) with a key set, an asymmetric
algorithm with a secret (security-t238). A token the key cannot verify for any other reason (a key
of the set shorter than jose takes) is a `TokenInvalidError`, 401, never a 503 (security-t237). They are
checked when a token is verified, since settings in code (`.jwt({ ... })`) may come
after the config is loaded.

| Key                                    | Default         | What                                                                                                                    |
| -------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `SECURITY_JWT`                         | on              | `off` refuses every call that needs authentication                                                                      |
| `SECURITY_JWT_HEADER`                  | `Authorization` | the header read                                                                                                         |
| `SECURITY_JWT_SCHEME`                  | `Bearer`        | its scheme                                                                                                              |
| `SECURITY_JWT_JWKS_URL`                | empty           | the key set of the identity provider; kept and refreshed (see above)                                                    |
| `SECURITY_JWT_JWKS_TIMEOUT_MS`         | `5000`          | time limit of fetching it                                                                                               |
| `SECURITY_JWT_JWKS_CACHE_MAX_AGE_MS`   | `600000`        | how long a fetched key set is used before it is fetched again                                                           |
| `SECURITY_JWT_JWKS_STALE_MAX_AGE_MS`   | `3600000`       | how long after that the last good key set is used while fetching it fails                                               |
| `SECURITY_JWT_SECRET`                  | empty           | shared secret of HS256 tokens, at least 32 bytes; a secret, masked and removed from the environment                     |
| `SECURITY_JWT_ISSUERS`                 | empty           | accepted `iss`; required, empty (any) only on a local run (`IS_LOCAL`)                                                  |
| `SECURITY_JWT_AUDIENCES`               | empty           | accepted `aud`; required, empty (any) only on a local run (`IS_LOCAL`)                                                  |
| `SECURITY_JWT_ALLOWED_CLIENTS`         | empty           | accepted `azp` / `client_id`; empty: any                                                                                |
| `SECURITY_JWT_ALGORITHMS`              | empty           | accepted algorithms (`RS256;ES256`); empty: the asymmetric ones for a key set, `HS*` for a secret                       |
| `SECURITY_JWT_TYPES`                   | `at+jwt`        | accepted `typ` (RFC 9068), `application/` optional; empty: any                                                          |
| `SECURITY_JWT_CLOCK_TOLERANCE_SECONDS` | `5`             | clock difference allowed for `exp`, `nbf` and `iat`                                                                     |
| `SECURITY_JWT_GROUPS_CLAIM`            | empty           | the claim of the user groups (the group rules then need no `@LoadPermissions`); empty: groups come with the permissions |
| `SECURITY_JWT_TENANT_CLAIM`            | empty           | the claim of the organization (tenant), written to `caller.tenantId`; empty: the token says none                        |

A service of several organizations names the claim of the organization: `org_id` (Auth0, WorkOS),
`tid` (Entra ID), `organization` (Keycloak). Its value is a text, or a list of one text; a token
whose claim is anything else, such as a user's two organizations at once, is refused with
`TokenInvalidError` (401), since a call taken as one without a tenant would share the kept answers
of the calls that have none (security-t420). `@leyyo/caller-cache` and `@leyyo/caller-idempotency`
read `caller.tenantId` without any wiring, the audit events name it, and repositories take it with
`entityContext.use({ isolation: { tenant: () => caller.tenantId } })`.

In code: `.jwt({ issuers: ['https://id.leyyo.dev'] })` of the setup; code wins over the
environment. `provider.get(JwtSecurityProvider).verify(token)` verifies a token outside a call
too, and `settings.current` gives the settings in effect.
