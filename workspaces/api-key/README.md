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

                    ░██       ░██
                              ░██
 ░██████  ░████████ ░██       ░██    ░██░███████ ░██    ░██
      ░██ ░██    ░██░██░██████░██   ░██░██    ░██░██    ░██
 ░███████ ░██    ░██░██       ░███████ ░█████████░██    ░██
░██   ░██ ░███   ░██░██       ░██   ░██░██       ░██   ░███
 ░█████░██░██░█████ ░██       ░██    ░██░███████  ░█████░██
          ░██                                           ░██
          ░██                                     ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 security
🟩 auth
🟩 authentication
🟩 api-key

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

# @leyyo/security-api-key

The `api-key` scheme of `@Authenticate` of `@leyyo/security`: a key in the `Api-Key` header,
checked by a verifier of the application. Meant for partners and machines that cannot get a token
from the identity provider.

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-api-key
```

Once at startup, before handlers are compiled:

```ts
import { apiKeyAuth } from '@leyyo/security-api-key';

apiKeyAuth.install(async (key) => {
  const found = await keys.findByHash(sha256(key));
  return found === undefined ? undefined : { clientId: found.clientId };
});
```

```ts
@Controller()
@Authenticate('jwt', 'api-key')
class FeedController {}
```

A known key writes `AUTH_SCHEME` (`api-key`), `AUTH_CLAIMS` (the verifier's `claims`, else `azp`
and, with a user, `sub`), `caller.clientId` and `caller.userId`. An unknown, revoked or expired key
fails with `CredentialsInvalidError` of `@leyyo/security` (401); the key is never kept or logged.
Keep keys hashed, never in clear.

## Settings

| Key                       | Default   | What                                                                                                          |
| ------------------------- | --------- | ------------------------------------------------------------------------------------------------------------- |
| `SECURITY_API_KEY`        | on        | `off`: calls carry no credential of the `api-key` scheme                                                      |
| `SECURITY_API_KEY_HEADER` | `Api-Key` | the header read                                                                                               |
| `SECURITY_API_KEY_QUERY`  | `false`   | also takes the key from the query parameter `apiKey`; keys in URLs end up in access logs, a warning is logged |

In code: `apiKeyAuth.settings.configure({ query: true })`.
