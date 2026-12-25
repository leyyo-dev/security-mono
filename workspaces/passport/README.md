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

                                                                    ░██
                                                                    ░██
░████████  ░██████  ░███████░███████ ░████████  ░███████ ░██░████░████████
░██    ░██      ░██░██     ░██       ░██    ░██░██    ░██░███       ░██
░██    ░██ ░███████ ░███████░███████ ░██    ░██░██    ░██░██        ░██
░███   ░██░██   ░██       ░██     ░██░███   ░██░██    ░██░██        ░██
░██░█████  ░█████░██░███████░███████ ░██░█████  ░███████ ░██         ░████
░██                                  ░██
░██                                  ░██
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 security
🟩 auth
🟩 authentication
🟩 passport
🟩 oauth2
🟩 openid-connect
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security-passport

Federated sign-in ("sign in with Google", any OAuth 2.0 or OpenID Connect provider) for a Leyyo
service: Passport strategies, used by name, on the HTTP requests of any Leyyo server provider.
Passport itself, `express-session` and a session store are not needed: the state a strategy keeps
between the start and the callback travels in one encrypted cookie. Sign-in pages are the
application's; this package is the server side.

## Setup

```bash
npm install @leyyo/core @leyyo/common-http @leyyo/server @leyyo/security-passport passport-oauth2
```

Use the strategies once at start, each under a kebab-case name:

```ts
import { passportSignIn } from '@leyyo/security-passport';
import { Strategy as OAuth2Strategy } from 'passport-oauth2';

passportSignIn.use(
  'acme',
  new OAuth2Strategy(
    {
      authorizationURL: 'https://id.acme.example/authorize',
      tokenURL: 'https://id.acme.example/token',
      clientID: 'orders',
      clientSecret: process.env.ACME_CLIENT_SECRET,
      callbackURL: 'https://orders.acme.example/auth/acme/callback',
      state: true,
      pkce: true,
    },
    (accessToken, refreshToken, profile, done) => done(null, { accessToken, profile }),
  ),
);
```

A route of the start and one of the callback each call `authenticate`:

```ts
@Controller('/auth')
class SignInController {
  @Get('/acme')
  start(ctx: HandlerContext): Promise<SignInResult> {
    // 302 to the identity provider; Location and the state cookie are set on the answer.
    return passportSignIn.authenticate('acme', ctx, { scope: ['openid', 'email'] });
  }

  @Get('/acme/callback')
  async callback(ctx: HandlerContext): Promise<Session> {
    const { user } = await passportSignIn.authenticate('acme', ctx);
    return sessions.open(user); // the application's own session or token
  }
}
```

| Outcome         | Answer                                                                              |
| --------------- | ----------------------------------------------------------------------------------- |
| `redirect`      | status (302 by default), `Location`, `Cache-Control: no-store` set on the answer    |
| `success`       | `{ strategy, user, info }`, also written to `FEDERATED_IDENTITY` of the call        |
| `pass`          | the strategy had nothing to do with the request                                     |
| refused         | `SignInFailedError` (401): cancelled, a `state` that does not match, a refused code |
| provider failed | `SignInUnavailableError` (502): an error of the strategy, or `timeoutMs` passed     |

A strategy reads an Express-like request made from the call: `method`, `url` and `originalUrl`
with the query, `path`, `query`, `params`, `headers`, `body`, `get(name)`, `protocol` and `secure`
(TLS of the call, through a trusted proxy too), `ip`, `session`. Give strategies an absolute
`callbackURL`: `trust proxy` reads as off, so a relative one is built from `Host`.

## Settings

`SECURITY_PASSPORT_*`, or `passportSignIn.configure({ ... })` in code (code wins):

| Key                                       | Default         | What                                                                        |
| ----------------------------------------- | --------------- | --------------------------------------------------------------------------- |
| `SECURITY_PASSPORT_SECRET`                |                 | encrypts the state cookie (A256GCM); at least 32 bytes, the same everywhere |
| `SECURITY_PASSPORT_COOKIE_NAME`           | `leyyo-sign-in` | the state cookie                                                            |
| `SECURITY_PASSPORT_COOKIE_PATH`           | `/`             | its path                                                                    |
| `SECURITY_PASSPORT_COOKIE_SAME_SITE`      | `lax`           | `none` for a `form_post` callback (Sign in with Apple), always `Secure`     |
| `SECURITY_PASSPORT_STATE_MAX_AGE_SECONDS` | `600`           | how long a started sign-in may take                                         |
| `SECURITY_PASSPORT_TIMEOUT_MS`            | `30000`         | the time limit of one step (the token request of a callback)                |

The cookie is `HttpOnly` and `Secure` (only a local run, `IS_LOCAL`, leaves `Secure` out for plain
HTTP). A strategy that keeps a state needs the secret: a shorter one is a `ConfigValueError`. A
cookie that cannot be read (`%zz`, another secret, changed by the client) or expired is no state, so a
forged or replayed callback is refused by the strategy's own `state` check. The cookie is deleted
once the strategy has used its state.

## Developer errors

| Key                                        | When                                  |
| ------------------------------------------ | ------------------------------------- |
| `leyyo.security.passport.strategy-set`     | a name used twice                     |
| `leyyo.security.passport.invalid-name`     | a name that is not kebab-case         |
| `leyyo.security.passport.no-strategy`      | an object without `authenticate`      |
| `leyyo.security.passport.unknown-strategy` | `authenticate` with a name never used |
| `leyyo.security.passport.no-http-request`  | `authenticate` outside an HTTP call   |

## The grants in the tokens

Tokens of Keycloak, Auth0 or Entra ID that carry roles, permissions or groups are read by the
claims mappers of `@leyyo/security` (`claimsMappers`, `tokenGrants`); see its README, "Grants in
the token".

Tests: security-t274 to security-t281.
