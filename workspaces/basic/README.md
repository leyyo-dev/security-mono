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

░██                          ░██
░██
░████████  ░██████  ░███████ ░██ ░███████
░██    ░██      ░██░██       ░██░██    ░██
░██    ░██ ░███████ ░███████ ░██░██
░███   ░██░██   ░██       ░██░██░██    ░██
░██░█████  ░█████░██░███████ ░██ ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 security
🟩 auth
🟩 authentication
🟩 basic
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security-basic

The `basic` scheme of `@Authenticate` of `@leyyo/security`: a user and a password in
`Authorization: Basic <base64 of user:password>`, checked by a verifier of the application. Meant
for tools and internal endpoints; users of a product sign in through the identity provider (the
`jwt` scheme).

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-basic
```

The scheme is given to the security provider the application attaches, once at startup, before
handlers are compiled:

```ts
import { secretMatcher } from '@leyyo/security';
import { basicAuth } from '@leyyo/security-basic';
import { JwtSecurityProvider } from '@leyyo/security-jwt';

// A user of a tool, its password from the config:
const basic = basicAuth.scheme((user, password) =>
  secretMatcher.equals(user, settings.user) && secretMatcher.equals(password, settings.password)
    ? { userId: user }
    : undefined,
);
JwtSecurityProvider.create().security({ schemes: { basic } }).attach();
```

A service without JWTs attaches `PlainSecurityProvider` of `@leyyo/security` the same way.

```ts
@Controller()
@Authenticate('jwt', 'basic')
class ReportController {}
```

A right credential writes `AUTH_SCHEME` (`basic`), `AUTH_CLAIMS` (the verifier's `claims`, else
`{ sub: userId }`) and `caller.userId`, with `tenantId` of the verifier
`caller.tenantId`; nothing of a credential before it stays (security-t422). A wrong or malformed one fails with
`CredentialsInvalidError` of `@leyyo/security` (401); the password is never kept or logged (security-t229).
Every 401 of `@Authenticate` that tried `basic` (no credential, or a refused one) asks with
`WWW-Authenticate: Basic realm="api", charset="UTF-8"` (RFC 7617 2), among the challenges of the
other schemes it tried; a browser shows the realm in its sign-in box. The realm is
`SECURITY_BASIC_REALM`, quoted, with `"` and `\` escaped. Compare
a configured password with `secretMatcher.equals` of `@leyyo/security` (constant time; `===` tells
an attacker how many characters matched); passwords of users are kept with a password hash
(argon2, bcrypt, scrypt), whose library compares them.

## Only over TLS

Basic sends the password readable, so it is safe only inside TLS (RFC 7617 4). Credentials that
came over plain HTTP are refused before they are checked, with `PlainTextCredentialsError` of
`@leyyo/security` (403, params `{ scheme: 'basic' }`), so a wrong client learns of it at once
instead of sending the password in plain text for months (security-t254). Whether a call came over
TLS is `requestTls` of `@leyyo/core`: the scheme a trusted proxy states when `@leyyo/caller-ip` is
imported and the ingress is among its `CALLER_IP_TRUSTED_PROXIES` (`X-Forwarded-Proto`, `Forwarded:
proto=`; an ingress that ends TLS makes the socket of the service plain HTTP), else the socket of
the server. A transport that cannot tell lets the call pass. A developer machine (`IS_LOCAL`) only
gets one warning, and so does a deploy that sets `SECURITY_BASIC_PLAIN_TEXT_REASON` (a network
trusted end to end, a mesh with mTLS between the pods), with the reason in it (security-t255).

## Settings

| Key                                | Default         | What                                                                                         |
| ---------------------------------- | --------------- | -------------------------------------------------------------------------------------------- |
| `SECURITY_BASIC`                   | on              | `off`: calls carry no credential of the `basic` scheme                                       |
| `SECURITY_BASIC_HEADER`            | `Authorization` | the header read                                                                              |
| `SECURITY_BASIC_REALM`             | `api`           | the realm of the challenge of a 401 (`WWW-Authenticate: Basic realm="api", charset="UTF-8"`) |
| `SECURITY_BASIC_PLAIN_TEXT_REASON` | —               | why credentials may come over plain HTTP here; unset, such a call is refused (403)           |

In code: `basicAuth.settings.configure({ header: 'Proxy-Authorization' })`.
