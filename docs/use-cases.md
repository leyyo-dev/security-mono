# Use cases

The reasons behind the security packages, written down for the examples, the tutorials and the
getting-started guide (Phase 6 of leyyo/common-mono's `todo.md`), so each one can tell the story
behind its API. One section per feature: the situation, what a NestJS team does today, what Leyyo
offers, and what it brings.

## Several schemes, exactly one credential

**Situation.** An endpoint accepts a user's JWT or a partner's API key. A call that carries both,
or a wrong JWT next to a valid key, must not be let through by whichever scheme is tried last.

**In NestJS.** `@nestjs/passport` takes `AuthGuard(['jwt', 'api-key'])`: the strategies are tried
in order, and the first that succeeds wins. An invalid JWT falls through to the API key, and a
call with credentials of two schemes is accepted.

**What Leyyo offers.** `@Authenticate('jwt', 'api-key')` of `@leyyo/security` takes the one
credential the call carries among the listed schemes. None is 401; credentials of two schemes are
`MultipleCredentialsError` (400); an invalid credential fails with its scheme's error and never
falls through.

```ts
import { jwtAuth } from '@leyyo/security-jwt';
import { apiKeyAuth } from '@leyyo/security-api-key';

jwtAuth.install();
apiKeyAuth.install(async (key) => {
  const found = await keys.findByHash(sha256(key));
  return found === undefined ? undefined : { clientId: found.clientId };
});

@Controller()
@Authenticate('jwt', 'api-key')
class FeedController {}
```

**What it brings.**

- No way to reach a route with a broken credential by adding another one.
- `AUTH_SCHEME` says which scheme the call used, for logs and later rules.
- A scheme name without an installed scheme fails at start
  (`leyyo.security.auth.unknown-scheme`), not on the first call.
- An own scheme is `authSchemes.register(name, { extract, verify })`.

## The same authentication on every transport

**Situation.** A service has HTTP routes, a GraphQL endpoint, a WebSocket server, gRPC methods and
broker listeners. The same rule (a valid token, a permission) must hold on each.

**In NestJS.** Guards are shared, but each one branches on `ExecutionContext.getType()` and reads
the request, the GraphQL context, the WebSocket client or the gRPC metadata in its own way;
Passport strategies expect an HTTP request, so GraphQL and WebSocket need `getRequest` overrides.

**What Leyyo offers.** The schemes read the credential from `CALL_REQUEST` of `@leyyo/core`, the
caller's request on any transport: the HTTP or GraphQL request, the upgrade request of a WebSocket
connection (verified again for every message), the metadata of a gRPC call, the headers of a
broker message.

**What it brings.**

- One decorator, the same behaviour everywhere.
- A token that expires or is revoked while a WebSocket stays open fails from the next message.
- An own scheme gets the same reach without transport code.

## JWT verification that survives an identity provider outage (2026-11-16)

**Situation.** The identity provider's key set (JWKS) is fetched over the network. When the
provider is down for ten minutes, every service that cannot fetch it starts refusing valid tokens
as 401, and the front ends log everyone out.

**In NestJS.** `@nestjs/jwt` with passport-jwt and jwks-rsa (or jose's `createRemoteJWKSet`)
caches the key set and limits refetches for unknown keys. A fetch failure surfaces as an error of
the strategy, which becomes a 401 unless the team maps it; keeping the last good set past its age
is code a team writes itself.

**What Leyyo offers.** `@leyyo/security-jwt` keeps the key set for
`SECURITY_JWT_JWKS_CACHE_MAX_AGE_MS`, refetches at once (at most every 30 seconds) for an unknown
`kid`, and while fetching fails it keeps using the last good set for
`SECURITY_JWT_JWKS_STALE_MAX_AGE_MS`, with jittered back-off and one fetch at a time. When it
truly cannot verify, the call fails with `KeySetUnavailableError` (503), never with a 401.

**What it brings.**

- A short outage of the identity provider is invisible to users.
- A 503 tells the client to retry, instead of signing the user out.
- Key rotation works without a restart; a new key during an outage is a 503, not a rejection.
- The key set is fetched with `HttpClient` of `@leyyo/http`, sending no token, correlation id or
  baggage to the third party.

## JWT defaults that cannot be weakened

**Situation.** Most JWT incidents are configuration: any audience accepted, a token of another
service let in, `alg: none`, a token in a URL that ends up in access logs.

**In NestJS.** passport-jwt and `@nestjs/jwt` are correct when configured; `audience` and
`issuer` are optional, and `ExtractJwt.fromUrlQueryParameter` is one option away.

**What Leyyo offers.** Always on: the signature by a key of the set by `kid` (never `jku`, `x5u`
or `x5c`), never `alg: none`, `exp` required, `typ` checked (`at+jwt`, RFC 9068), unknown `crit`
refused. `SECURITY_JWT_ISSUERS` and `SECURITY_JWT_AUDIENCES` are required outside a local run; a
secret under 32 bytes is refused. The token is read only from the header. Revocation is a hook:

```ts
jwtAuth.useRevocation({
  isSessionRevoked: (sid) => sessions.isEnded(sid),
  isTokenRevoked: (jti) => usedTokens.has(jti),
});
```

**What it brings.**

- A forgotten setting fails the first verification with a `ConfigValueError`, instead of opening
  the service.
- Logged-out sessions and used tokens are refused (`TokenRevokedError`, 401).
- `TokenExpiredError` and `TokenInvalidError` are told apart, so a front end refreshes only when
  it should.

## Token checks of modern OAuth

**Situation.** A payment route needs a recent sign-in with MFA; an admin route must refuse
machine tokens; a service-only route must refuse users; a high-value route needs a token bound to
the client (DPoP or mTLS) or a specific `authorization_details` entry.

**In NestJS.** None of these exists; each is a hand-written guard reading the claims, usually
without the standards' details (ACR levels, `amr` values, `cnf` proofs).

**What Leyyo offers.** Decorators of `@leyyo/security`, each with its own 403 error:

```ts
@Post('/payments')
@RequireAcr('medium') // acr at least medium of SECURITY_ACR_LEVELS
@RequireAmr('mfa', 'hwk') // RFC 8176
@MaxAuthAge(300) // signed in at most five minutes ago
@RequireBoundToken() // cnf: DPoP jkt or mTLS x5t#S256, with its proof
@RequireAuthorizationDetails('payment_initiation') // RFC 9396
pay(input: PaymentDto): Promise<PaymentDto> { ... }
```

Others: `@AllowOwnAudience`, `@AllowClient`, `@DenyM2m`, `@RequireM2m`, `@AllowM2m`,
`@DenyDelegation` (RFC 8693 `act`), and `@SkipTokenCheck` to cancel a class rule on a method.

**What it brings.**

- Step-up authentication and sender-constrained tokens as one line each.
- `@RequireBoundToken` without a proof verifier (`tokenChecks.useBindingVerifier`) fails at start:
  a `cnf` claim alone proves nothing.
- A token without `sub` is a machine only when `SECURITY_IS_SUBLESS_MACHINE=true`, so a user's
  token of a provider that leaves `sub` out never passes as a service.

## Rules on any claim

**Situation.** A route is for gold and platinum customers only; another must refuse sandbox
tokens; a third needs an employee number.

**In NestJS.** A `RolesGuard`-style recipe per claim, reading `request.user`.

**What Leyyo offers.** `@AllowClaim`, `@DenyClaim`, `@RequireClaim`, `@CheckClaim` and
`@SkipClaim`, on the claims of any scheme (`AUTH_CLAIMS`):

```ts
@AllowClaim('tier', 'gold', 'platinum')
@DenyClaim('env', 'sandbox')
@CheckClaim('age', (v) => typeof v === 'number' && v >= 18)
```

**What it brings.**

- List claims, dotted names for nested claims, strict comparison, the same on every scheme.
- The errors (`ClaimRequiredError`, `ClaimDeniedError`) name the claim, never its value.

## Permissions that read the same in every service of a group

**Situation.** A group of services (a gateway service and its manager) share actions. Each
service's code should say "may set immutable" without hard-coding which group it belongs to,
while IAM and the token hold the full name.

**In NestJS.** A `PermissionsGuard` recipe or CASL; permission names are strings each team
invents, and nothing checks at start that a permission rule has authentication in front of it.

**What Leyyo offers.** `@HasPermission` and `@DenyPermission` ask `permissionEvaluation`.
Names are `<scope>:<action>` (`glo:` for every service, a project group, an entity); `this:` is
the project group of the service, from its package.json or its `-mono` name.

```ts
@Resource('voucher')
class VoucherController {
  @HasPermission('confirm') // voucher:confirm or glo:confirm
  confirm(): void { ... }

  @HasPermission('this:set-immutable') // gateway:set-immutable in the gateway group
  freeze(): void { ... }
}
```

**What it brings.**

- The same code in every service of a group.
- Every permission, role and group rule without `@Authenticate` in its chain fails at start
  (`leyyo.security.auth.no-authentication`): no rule silently checks an anonymous caller.
- A product replaces the evaluator once (`permissionEvaluation.use(...)`); `@HasRole`,
  `@HasGroup` and the field rules use the same decision.

## Named gates

**Situation.** Some actions need a condition of the call: work hours, a recent MFA, a second
approver. Written as code inside a permission, it hides; written as free code in data, it is a
risk.

**In NestJS.** A guard per condition, or CASL conditions on fields of the subject.

**What Leyyo offers.** A gate is a named, synchronous condition registered in code
(`@GateHandler('work-hours')` on a method of an injectable, or `gates.register`), used on routes
with `@Gate(...)` and by grants of the product's evaluator.

```ts
@Injectable()
class OfficeGates {
  @GateHandler('work-hours')
  workHours(q: GateQuestion): boolean { ... }
}

@Gate('work-hours', 'mfa-recent')
export(): string { ... }
```

**What it brings.**

- Data can name a gate but never run code.
- An unknown gate fails at start (`leyyo.security.gate.unknown`); a closed one is
  `GateClosedError` (403) with its name.

## Policies on the records a handler returns

**Situation.** A user may read their own orders and admins all of them; closed orders cannot be
updated. The rule belongs to the record, not to the route.

**In NestJS.** CASL (`@casl/ability`) is the common answer and is good: abilities are built per
user and checked in the service. Applying them to every answer is code the team writes.

**What Leyyo offers.** A `@Policy` class per record class with `@Allow` and `@Deny` methods, and
`@Authorize(action)` on the handler, which checks a record or filters a list:

```ts
@Policy(Order)
class OrderPolicy {
  @Allow('read', 'update')
  owner(order: Order, subject: PolicySubject): boolean {
    return order.ownerId === subject.userId;
  }

  @Deny('update', 'delete')
  closed(order: Order): boolean {
    return order.status === 'closed';
  }
}

@Authorize('read') // or { list: 'deny' } to refuse a list as a whole
list(): Order[] { ... }
```

**What it brings.**

- A `{ items, pagination }` answer keeps its pagination as the handler gave it, and the docs say
  plainly that `total` counts before the policy; where it must be right, `@AuthorizeQuery` below.
- A `@Policy` class has its own stereotype (`policy`), so it is told apart from services.

## Record rules as query filters

**Situation.** A list of projects must show only the projects the caller may see, with `limit`,
`offset` and `total` right. Filtering after the read breaks paging; a hidden record must answer
404, not 403, so its existence does not leak.

**In NestJS.** CASL's `accessibleBy` (`@casl/prisma`, `@casl/mongoose`) turns abilities into a
query condition for those ORMs; markers such as owner, parent, classification and boundaries are
modelled by each team.

**What Leyyo offers.** Record markers on the class (`@Owner`, `@Parent`, `@Classification`,
`@Boundary`, `@Contains`), ACL tokens on every record, and two route decorators:
`@AuthorizeQuery('see')` filters lists and reports in the query; `@AuthorizeRecord('update')`
makes hidden records not found for reads and writes, and refuses storing a record where the
caller could not see it. `recordAccess.conditions(action, cls)` builds the conditions from the
subject the product gives once (`recordAccess.useSubject(...)`); `@leyyo/security-entity`
(leyyo/entity-mono) applies them to the repositories.

**What it brings.**

- Paging and totals stay right, because the filter is in the query.
- The markers are guarded on writes: changing one needs `set-marker`, an insert takes the caller
  as owner.
- A route with these decorators but no subject source or applier fails at start.

## Field access in both directions

**Situation.** Salary is visible to HR, writable by HR admins, never visible to contractors. Both
the answer and the write must follow the same rule, on every transport and in every repository.

**In NestJS.** class-transformer groups or `@Exclude` hide fields in answers; writes are checked
by hand. CASL's `permittedFieldsOf` lists fields, and applying it to both sides is the team's
code.

**What Leyyo offers.** `@CanView`, `@CanSet`, `@CanUpdate`, `@CanClear` and their `@Deny*`
counterparts on fields; `securityHooks.install()` makes `fieldGuard` of `@leyyo/core` answer from
them.

```ts
class Employee {
  @Field('number')
  @CanView({ permission: ['salary.read'], group: ['hr'] })
  @DenyView({ group: ['contractors'] })
  @CanUpdate({ permission: ['salary.write'] })
  salary?: number;
}
```

**What it brings.**

- Answers leave out what the caller may not see; a write the caller may not make is
  `FieldAccessDeniedError` (403), raised by the repositories of `@leyyo/entity` before they write.
- Only a caller's call is checked; jobs and events of other services write as the system.
- The write check reaches into nested DTOs (2026-11-20): a mechanic's pay inside a shop's
  `team` is as protected as a top-level field, named `team.1.pay` in the error.
- `@Facet('salary')` lets data decide a field instead of rules in code (`facetResolution.use`),
  closed when no resolver is set; the `@Deny*` rules still win.

## Conflicting decorators fail at start

**Situation.** A route carries `@AllowM2m()` (services skip the permission rules) and
`@MaxAuthAge(300)` (a recent user sign-in). The two cannot both make sense; whichever runs first
decides silently.

**In NestJS.** Nothing checks combinations of guards and metadata.

**What Leyyo offers.** The registry of `@leyyo/core` declares conflicts between decorators
(`@AllowM2m` against `@RequireAcr`, `@RequireAmr`, `@MaxAuthAge`; `@RequireM2m` against
`@DenyM2m` and the same three), and refuses them at startup.

**What it brings.**

- Contradictory security metadata is a start-up error with both names, never a production
  surprise.

## Basic and API keys for tools and partners

**Situation.** Internal tools use Basic authentication; partners call with an API key.

**In NestJS.** passport-http and passport-headerapikey, both community packages, through
`@nestjs/passport`; they work.

**What Leyyo offers.** `@leyyo/security-basic` and `@leyyo/security-api-key`, each with a
verifier of the application, installed once. They write the same `AUTH_SCHEME`, `AUTH_CLAIMS` and
`caller` fields as the JWT scheme, so every rule above works on them. The key or password is
never kept or logged; `?apiKey=` is off by default and warned about when turned on.

**What it brings.**

- The same rules (permissions, claims, field access) whatever the scheme.

## A `security` provider area (planned, todo [4])

**Situation.** Today each scheme package has its own `install()`, and `@Authenticate` can take a
`setCallback`. A product (an IAM) wants to set its security once, in one place.

**What Leyyo plans.** A `security` provider area, decided on 2026-11-11: `SecurityProvider` /
`SecuritySetup` with one hook method per decorator, a JWT provider a product's provider extends,
attached with `.security({ defaultSchemes })`, replacing `setCallback` and the per-package
`install()`.

**What it brings.** Security set up like every other Leyyo area (`.attach()`), and one class a
product overrides instead of several callbacks.

## Passport strategies and claims mappers (planned, todo [5])

**Situation.** Federated sign-in needs Google, Microsoft or SAML strategies; Keycloak puts roles
in `realm_access` / `resource_access`, Auth0 in `permissions`.

**In NestJS.** `@nestjs/passport` with more than 500 strategies is far ahead today; mapping each
provider's claims is the team's code.

**What Leyyo plans.** Passport strategies by name for federated sign-in, and a claims mapper per
identity provider that fills roles, permissions and groups for IAM.

## `@ApiKey` per route (planned, todo [6])

**What Leyyo plans.** Where the key is read (`{ in: 'header' | 'query' | 'cookie', name }`) as an
option of the route, feeding the OpenAPI security scheme of doc-mono as well, so it is never
written by hand in the document.

## Basic only over TLS (planned, todo [7])

**What Leyyo plans.** A Basic request that did not come over TLS is refused, judged by the
trusted `Forwarded` / `X-Forwarded-Proto` of the core (TLS ends at the ingress); a developer
machine gets only a warning. A password in clear on the wire is never accepted by mistake.
