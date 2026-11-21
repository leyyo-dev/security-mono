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

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

# @leyyo/security-basic

The `basic` scheme of `@Authenticate` of `@leyyo/security`: a user and a password in
`Authorization: Basic <base64 of user:password>`, checked by a verifier of the application. Meant
for tools and internal endpoints; users of a product sign in through the identity provider (the
`jwt` scheme).

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-basic
```

Once at startup, before handlers are compiled:

```ts
import { basicAuth } from '@leyyo/security-basic';

basicAuth.install(async (user, password) =>
  (await users.check(user, password)) ? { userId: user } : undefined,
);
```

```ts
@Controller()
@Authenticate('jwt', 'basic')
class ReportController {}
```

A right credential writes `AUTH_SCHEME` (`basic`), `AUTH_CLAIMS` (the verifier's `claims`, else
`{ sub: userId }`) and `caller.userId`. A wrong or malformed one fails with
`CredentialsInvalidError` of `@leyyo/security` (401); the password is never kept or logged. Compare
passwords in constant time (a hash library does).

## Settings

| Key                     | Default         | What                                                   |
| ----------------------- | --------------- | ------------------------------------------------------ |
| `SECURITY_BASIC`        | on              | `off`: calls carry no credential of the `basic` scheme |
| `SECURITY_BASIC_HEADER` | `Authorization` | the header read                                        |

In code: `basicAuth.settings.configure({ header: 'Proxy-Authorization' })`.
