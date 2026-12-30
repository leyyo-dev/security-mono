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
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security-api-key

The `api-key` scheme of `@Authenticate` of `@leyyo/security`: a key in the `Api-Key` header,
checked by a verifier of the application. Meant for partners and machines that cannot get a token
from the identity provider.

## Setup

```bash
npm install @leyyo/core @leyyo/server @leyyo/caller @leyyo/security @leyyo/security-api-key
```

The scheme is given to the security provider the application attaches, once at startup, before
handlers are compiled:

```ts
import { PlainSecurityProvider, secretMatcher } from '@leyyo/security';
import { apiKeyAuth } from '@leyyo/security-api-key';

const apiKey = apiKeyAuth.scheme(async (key) => {
  const found = await keys.findByHash(secretMatcher.hash(key));
  return found === undefined ? undefined : { clientId: found.clientId };
});
PlainSecurityProvider.create()
  .security({ defaultSchemes: ['api-key'], schemes: { 'api-key': apiKey } })
  .attach();
```

A service with JWTs too gives it to `JwtSecurityProvider` of `@leyyo/security-jwt` instead.

```ts
@Controller()
@Authenticate('jwt', 'api-key')
class FeedController {}
```

A known key writes `AUTH_SCHEME` (`api-key`), `AUTH_CLAIMS` (the verifier's `claims`, else `azp`
and, with a user, `sub`), `caller.clientId`, `caller.userId` and
`caller.tenantId` (`{ clientId, userId, tenantId }` of the verifier); one it does not answer is
cleared, so nothing of a credential before it stays (security-t421). An unknown, revoked or expired key
fails with `CredentialsInvalidError` of `@leyyo/security` (401); the key is never kept or logged (security-t228).
API keys have no standard `WWW-Authenticate` challenge, so the scheme adds none to a 401; the
challenges of the other schemes the route tried are still sent.
Keep keys hashed, never in clear: store `secretMatcher.hash(key)` and look the key up by it, or
compare a key with a known one through `secretMatcher.equals` / `equalsHash`, which take constant
time (`===` tells an attacker how many characters matched).

## Settings

| Key                       | Default   | What                                                                                                          |
| ------------------------- | --------- | ------------------------------------------------------------------------------------------------------------- |
| `SECURITY_API_KEY`        | on        | `off`: calls carry no credential of the `api-key` scheme                                                      |
| `SECURITY_API_KEY_HEADER` | `Api-Key` | the header read                                                                                               |
| `SECURITY_API_KEY_QUERY`  | `false`   | also takes the key from the query parameter `apiKey`; keys in URLs end up in access logs, a warning is logged |

In code: `apiKeyAuth.settings.configure({ query: true })`.

## A key read elsewhere on some routes

A scheme of its own name reads the key where those routes need it: a header, a query parameter or
a cookie (`ApiKeySource`, OpenAPI's `in` and `name`), in order, the first that holds one winning.
The routes name it in `@Authenticate`:

```ts
PlainSecurityProvider.create()
  .security({
    schemes: {
      'api-key': apiKeyAuth.scheme(verify),
      'partner-key': apiKeyAuth.scheme(verifyPartner, {
        from: [{ in: 'header', name: 'Partner-Key' }, { in: 'cookie', name: 'partner_key' }],
      }),
    },
  })
  .attach();

@Authenticate('partner-key')
export class PartnerApi { ... }
```

A query source is warned about at start, as `SECURITY_API_KEY_QUERY` is. A source without a name
or of another part fails with `leyyo.security.api-key.wrong-source`. The API documents show each
scheme as the OpenAPI `apiKey` scheme of its first source (`document()`; security-t249), without
being told (see "API documents" of `@leyyo/security`).
