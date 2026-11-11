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

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

# @leyyo/security-jwt

Verifies the JWT of the caller for `@Authenticate` of `@leyyo/security`, with `jose`
(re-exported as `jose`). The security decorators (`@Authenticate`, `@CheckIssuer`,
`@CheckAudience`, `@RequireScope`, `@HasGroup`, ...) come from `@leyyo/security`; this package
only gives `@Authenticate` its `jwt` scheme.

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-jwt
```

Once at startup, before handlers are compiled; nothing is set on import:

```ts
import { jwtAuth } from '@leyyo/security-jwt';

jwtAuth.install();
```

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

Always on, no setting turns them off: the signature by a key of the key set (by `kid`; `jku`,
`x5u` and `x5c` are never followed) or the secret, never `alg: none`; `exp` required; `exp`,
`nbf` and `iat` within the clock tolerance; `typ` one of `SECURITY_JWT_TYPES`; unknown `crit`
headers refused. `jwtAuth.useRevocation({ isSessionRevoked(sid), isTokenRevoked(jti) })`, once
at startup, refuses ended sessions and revoked or used tokens with `TokenRevokedError` (401).

A call without the header gets 401. A token that cannot be accepted fails the call with its own
error, all 401: `TokenExpiredError` (the front end refreshes and calls again) or
`TokenInvalidError` (malformed, a wrong signature, `iss`, `aud`, `nbf` or the client). A key set
that cannot be fetched is a `ServiceUnavailableError` (503). Permissions come from IAM through
`@LoadPermissions`, never from the token.

## Settings

Lists are separated by `;`. The key comes from `SECURITY_JWT_JWKS_URL` or, for HS256,
`SECURITY_JWT_SECRET`; without either, the first verification is a `DeveloperError`
(`leyyo.security.jwt.no-key`).

| Key                                    | Default         | What                                                                                                                     |
| -------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `SECURITY_JWT`                         | on              | `off` refuses every call that needs authentication                                                                       |
| `SECURITY_JWT_HEADER`                  | `Authorization` | the header read                                                                                                          |
| `SECURITY_JWT_SCHEME`                  | `Bearer`        | its scheme                                                                                                               |
| `SECURITY_JWT_QUERY`                   | `false`         | also takes the header from the query (`?--authorization=`), for WebSocket upgrades; tokens in URLs end up in access logs |
| `SECURITY_JWT_JWKS_URL`                | empty           | the key set of the identity provider; kept and refreshed by jose                                                         |
| `SECURITY_JWT_JWKS_TIMEOUT_MS`         | `5000`          | time limit of fetching it                                                                                                |
| `SECURITY_JWT_SECRET`                  | empty           | shared secret of HS256 tokens; a secret, masked and removed from the environment                                         |
| `SECURITY_JWT_ISSUERS`                 | empty           | accepted `iss`; empty: any                                                                                               |
| `SECURITY_JWT_AUDIENCES`               | empty           | accepted `aud`; empty: any                                                                                               |
| `SECURITY_JWT_ALLOWED_CLIENTS`         | empty           | accepted `azp` / `client_id`; empty: any                                                                                 |
| `SECURITY_JWT_ALGORITHMS`              | empty           | accepted algorithms (`RS256;ES256`)                                                                                      |
| `SECURITY_JWT_TYPES`                   | `at+jwt`        | accepted `typ` (RFC 9068), `application/` optional; empty: any                                                           |
| `SECURITY_JWT_CLOCK_TOLERANCE_SECONDS` | `5`             | clock difference allowed for `exp`, `nbf` and `iat`                                                                      |
| `SECURITY_JWT_GROUPS_CLAIM`            | empty           | the claim of the user groups; empty: groups come with the permissions (`@LoadPermissions`)                               |

In code: `jwtAuth.settings.configure({ issuers: ['https://id.leyyo.net'] })`; code wins over the
environment. `jwtAuth.verify(token)` verifies a token outside a call too.
