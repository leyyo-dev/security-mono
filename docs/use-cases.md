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
import { JwtSecurityProvider } from '@leyyo/security-jwt';
import { apiKeyAuth } from '@leyyo/security-api-key';

const apiKey = apiKeyAuth.scheme(async (key) => {
  const found = await keys.findByHash(sha256(key));
  return found === undefined ? undefined : { clientId: found.clientId };
});
JwtSecurityProvider.create()
  .security({ schemes: { 'api-key': apiKey } })
  .attach();

@Controller()
@Authenticate('jwt', 'api-key')
class FeedController {}
```

**What it brings.**

- No way to reach a route with a broken credential by adding another one.
- `AUTH_SCHEME` says which scheme the call used, for logs and later rules.
- A scheme name the provider does not have fails at start
  (`leyyo.security.auth.unknown-scheme`), not on the first call.
- An own scheme is one more entry of
  `.security({ schemes: { name: { extract, verify, challenge? } } })`.

**security-u12**

## The same authentication on every transport

**Situation.** A service has HTTP routes, a GraphQL endpoint, a WebSocket server, gRPC methods and
broker listeners. The same rule (a valid token, a permission) must hold on each.

**In NestJS.** Guards are shared, but each one branches on `ExecutionContext.getType()` and reads
the request, the GraphQL context, the WebSocket client or the gRPC metadata in its own way;
Passport strategies expect an HTTP request, so GraphQL and WebSocket need `getRequest` overrides.

**What Leyyo offers.** The schemes read the credential from `CALL_REQUEST` of `@leyyo/core`, the
caller's request on any transport: the HTTP or GraphQL request, the upgrade request of a WebSocket
connection (verified again for every message), the metadata of a gRPC call, the headers of a
broker message or a queue job.

**What it brings.**

- One decorator, the same behaviour everywhere.
- A token that expires or is revoked while a WebSocket stays open fails from the next message.
- An own scheme gets the same reach without transport code.

**security-u13** security-t153, security-t222, security-t223, security-t224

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

**security-u14**

## JWT defaults that cannot be weakened

**Situation.** Most JWT incidents are configuration: any audience accepted, a token of another
service let in, `alg: none`, a token in a URL that ends up in access logs.

**In NestJS.** passport-jwt and `@nestjs/jwt` are correct when configured; `audience` and
`issuer` are optional, and `ExtractJwt.fromUrlQueryParameter` is one option away.

**What Leyyo offers.** Always on: the signature by a key of the set by `kid` (never `jku`, `x5u`
or `x5c`), never `alg: none`, `exp` required, `typ` checked (`at+jwt`, RFC 9068), unknown `crit`
refused. `SECURITY_JWT_ISSUERS` and `SECURITY_JWT_AUDIENCES` are required outside a local run; a
secret under 32 bytes is refused. The token is read only from the header. Revocation is a method
of the provider, overridden by the provider of a product:

```ts
class AcmeSecurityProvider extends JwtSecurityProvider {
  override isSessionRevoked(sid: string): Promise<boolean> {
    return sessions.isEnded(sid);
  }
}
```

**What it brings.**

- A forgotten setting fails the first verification with a `ConfigValueError`, instead of opening
  the service.
- Logged-out sessions and used tokens are refused (`TokenRevokedError`, 401).
- `TokenExpiredError` and `TokenInvalidError` are told apart, so a front end refreshes only when
  it should.

**security-u15**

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
- `@RequireBoundToken` without a proof verifier (`verifyBinding` of the provider) fails at start:
  a `cnf` claim alone proves nothing.
- A token without `sub` is a machine only when `SECURITY_IS_SUBLESS_MACHINE=true`, so a user's
  token of a provider that leaves `sub` out never passes as a service.

**security-u16**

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

**security-u17**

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
- A route that takes a signed webhook has no user: `@Public()` next to `@VerifyWebhook` (a rule
  tagged `secures-itself`) starts on an application that authenticates every route, and the
  signature is still checked (security-t286). The rule on the controller stays under a method's
  `@Public()` too: only the user is not asked for (security-t289).
- The provider of a product overrides `hasPermission` (and `hasRole`, `hasGroup`); the endpoint
  rules and the field rules use the same decision.

**security-u18**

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

**security-u19**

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

- `@Authorize` checks after the handler, so it is refused at start on a route that writes (a
  `POST`, a mutation, a message): the write would commit before the 403. `@AuthorizeRecord`
  below checks the record first.
- A `{ items, pagination }` answer says `more` instead of `total`, which would count the records
  the caller may not see; where an exact `total` is needed, `@AuthorizeQuery` below.
- The records in the fields of a record are checked too, each by its own policy: a denied one is
  dropped from a list, and one in a single field takes the nearest entry of a list with it: an order
  whose `owner` the caller may not see is missing from the orders. A single order with such an owner
  is a 403 (security-t347, security-t348, security-t367).
- A `@Policy` class has its own stereotype (`policy`), so it is told apart from services.

**security-u20**

## Record rules as query filters

**Situation.** A list of projects must show only the projects the caller may see, with `limit`,
`offset` and `total` right. Filtering after the read breaks paging; a hidden record must answer
404, not 403, so its existence does not leak.

**In NestJS.** CASL's `accessibleBy` (`@casl/prisma`, `@casl/mongoose`) turns abilities into a
query condition for those ORMs; markers such as owner, parent, classification and boundaries are
modelled by each team.

**What Leyyo offers.** Record markers on the class (`@Owner`, `@Parent`, `@Classification`,
`@Boundary`, `@ContainsRecord`), ACL tokens on every record, and two route decorators:
`@AuthorizeQuery('see')` filters lists and reports in the query; `@AuthorizeRecord('update')`
makes hidden records not found for reads and writes, and refuses storing a record where the
caller could not see it. `recordAccess.conditions(action, cls)` builds the conditions from the
subject the provider gives (`recordSubject`); `@leyyo/security-entity`
(leyyo/entity-mono) applies them to the repositories.

**What it brings.**

- Paging and totals stay right, because the filter is in the query.
- The markers are guarded on writes: changing one needs `set-marker`, an insert takes the caller
  as owner.
- A route with these decorators but no subject source or applier fails at start.

**security-u21**

## Field access in both directions

**Situation.** Salary is visible to HR, writable by HR admins, never visible to contractors. Both
the answer and the write must follow the same rule, on every transport and in every repository.

**In NestJS.** class-transformer groups or `@Exclude` hide fields in answers; writes are checked
by hand. CASL's `permittedFieldsOf` lists fields, and applying it to both sides is the team's
code.

**What Leyyo offers.** `@CanView`, `@CanSet`, `@CanUpdate`, `@CanClear` and their `@Deny*`
counterparts on fields; the attached security provider makes `fieldGuard` of `@leyyo/core` answer
from them.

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
- `@Facet('salary')` lets data decide a field instead of rules in code (`facet` of the
  provider), closed by default; the `@Deny*` rules still win.
- The rules hold on a `@Public` route or GraphQL operation too (2026-11-26): it needs no token,
  but when the call sends one, `ReadCaller` reads the caller, so HR sees the salary on a public
  page while an anonymous visitor does not. A token the schemes refuse is no caller there, never
  a 401.

**security-u22**

**security-d197** security-t192, security-t193, security-t195 — A staff-only field on a public endpoint: Leyyo reads the caller when the call sends credentials and shows the field to the staff only, with no token required and a bad one never refused; in NestJS a public route skips the guard, so the field is the team's own check

**security-e209** security-t206 — A provider whose `denyPermission` reads the claims or an IAM snapshot, not the permission list: Leyyo's field rules read every token of the call, so a `@DenyView` bonus field is hidden from the restricted caller in the answer and a `@DenyUpdate` field refused, as `@DenyPermission` refuses the endpoint; in NestJS each serializer and service repeats the check by hand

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

**security-u23**

**security-d210** security-t207, security-t208, security-t213, security-t211, security-t212, security-t170, security-t151 — `@Authenticate() @DenyRole('banned')` without `@LoadPermissions`: Leyyo fails the start (`leyyo.security.auth.no-grants`; group rules exempt when the JWT scheme writes the groups from the token), and an endpoint deny rule that still meets grants never loaded throws `leyyo.security.auth.grants-not-loaded` (500) instead of reading no roles and letting the banned caller through; a `@Deny*` field rule in that state (a signed-in visitor of a `@Public` page while IAM is down) hides the field and refuses its write with a 403, so the page stays up and nothing leaks; in NestJS a roles guard reading `request.user.roles ?? []` lets them through without a word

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

**security-u24**

## One security provider

**Situation.** A product (an IAM) answers who the caller is, what it is granted, which records and
fields it reaches. It wants to set that once, in one place, and an application must not be able to
replace one answer by accident.

**In NestJS.** Each guard is a class of its own (`AuthGuard`, a roles guard, a CASL guard); a
product ships several guards and providers, and the application registers each one
(`APP_GUARD`, module imports). Nothing checks at start that a decorator has its guard.

**What Leyyo offers.** The `security` provider area (2026-11-22): `SecurityProvider` answers every
security decorator that needs code, one method per decorator (`loadPermissions`, `hasPermission`,
`recordSubject`, ...). `JwtSecurityProvider` adds the `jwt` scheme; a product's provider extends it
and overrides the answers of its IAM; the application attaches it like every other provider:

```ts
AcmeSecurityProvider.create()
  .acme({ url: IAM_URL })
  .jwt({ issuers: [ISSUER], audiences: ['orders'] })
  .security({ defaultSchemes: ['jwt'] })
  .attach();
```

**What it brings.**

- Security set up like every other Leyyo area (`.attach()`, `provider.report()`), one class a
  product overrides instead of several callbacks.
- A decorator whose answer has no default (`@LoadPermissions`, `@LoadSubject`, `@AuthorizeQuery`,
  `@RequireBoundToken`) fails at start when the provider does not answer it.
- The callbacks of the decorators are fixed: an application cannot replace one by `setCallback`.

**security-u25**

## A 401 tells the client how to sign in

**Situation.** A client, a browser or a tool calls a route without a credential, or with one that
is refused. HTTP says a 401 names how to authenticate in `WWW-Authenticate` (RFC 9110 11.6.1): a
browser opens its sign-in box for `Basic`, an OAuth client knows to send a bearer token, and a
route that takes several schemes names each of them.

**In NestJS.** `UnauthorizedException` answers `{ statusCode, message }` with no
`WWW-Authenticate`. `AuthGuard` of `@nestjs/passport` calls Passport with a callback, so Passport's
own challenge header is never written either; a team that wants it sets the header itself, in
`handleRequest` or an exception filter, for each scheme.

**What Leyyo offers.** Every 401 of `@Authenticate` (no credential, or one a scheme refused)
carries `WWW-Authenticate` with the challenges of the schemes it tried, comma-joined in their
order: `jwt` asks with `Bearer` (RFC 6750 3), `basic` with `Basic realm="api", charset="UTF-8"`
(RFC 7617 2, the realm from `SECURITY_BASIC_REALM`, quoted). API keys have no standard challenge
and add none; an own scheme gives its challenge with `challenge()`.

```ts
@Controller()
@Authenticate('jwt', 'basic')
class ReportController {}
// A call without a credential:
// HTTP/1.1 401 leyyo.core.UnauthorizedError
// WWW-Authenticate: Bearer, Basic realm="api", charset="UTF-8"
```

**What it brings.**

- Clients learn how to sign in from the answer, as HTTP expects, with nothing written per route.
- The no-credential 401 stays the same `leyyo.core.UnauthorizedError`, and a refused credential
  keeps its scheme's error; only the header is added.
- The header lives beside the error (`errorHeaders` of `@leyyo/core`), never in its params, so it
  is never shown, logged or put in the body; any code can ask an answer for a header the same way.

**security-u181** security-t178, security-t179, security-t180

## Lazy classes held to the start checks (2026-11-28)

**Situation.** An orders service marks its reports controller and a refund listener `@Lazy()`,
so their files load on first use. A developer adds `@DenyPermission('refund:approve')` to the
listener and forgets `@LoadPermissions`: the deny rule would read an empty list and let every
caller through. At start this stops the application; the listener, though, loads only later.

**In NestJS.** Guards are checked when they run, never at bootstrap; a missing step in the chain
shows up as a caller who got through.

**What Leyyo offers.** Every start check of `@leyyo/security` runs again over the classes of each
unit loaded after the start, before any of them is created or called (`catalog.onLoaded` of
`@leyyo/core`). A class that fails one fails its load with the check's own key
(`leyyo.security.auth.no-grants`), logged at `error`: the lazy controller answers that call with
the hidden 500, the listener's message try fails, and the next use checks again.

**What it brings.**

- Lazy loading never opens a hole the start would have refused (fail closed).
- The same keys and the same fixes as at start.

**security-u218** security-t214, security-t215, security-t216

## Tools of an MCP server behind the same checks (2026-12-18)

**Situation.** An agent calls the tools of an MCP server with the credentials of its user; a tool
that cancels an order needs the same authentication and role checks as the HTTP route that does.

**What Leyyo offers.** The security middleware takes part in the `mcp` context of
`@leyyo/llm-mcp`: `@Authenticate`, `@LoadPermissions` and the rules sit on a tool class as on a
controller.

**security-u285** security-t265

## Passport strategies and claims mappers (2026-12-18)

**Situation.** Federated sign-in needs Google, Microsoft, GitHub or any OpenID Connect provider:
the browser goes to the identity provider and comes back with a code, and the `state` and PKCE
verifier of the start must be found at the callback, on whichever instance takes it. Keycloak
puts the roles into `realm_access` / `resource_access`, Auth0 its permissions into `permissions`,
Entra ID its app roles into `roles`; every team writes that reading again.

**In NestJS.** `@nestjs/passport` runs the 500+ Passport strategies, with `express-session` (and a
session store shared by the instances) for the state, on Express or Fastify only. Mapping each
provider's claims into roles is the team's own code in its JWT strategy's `validate`.

**What Leyyo offers.** `passportSignIn` of `@leyyo/security-passport` runs the same Passport
strategies, by name, on the HTTP request of any Leyyo server provider, without Passport or a
session store: the state a strategy keeps travels in one encrypted cookie (A256GCM). A refusal or
a forged callback is `SignInFailedError` (401), an unreachable provider `SignInUnavailableError`
(502); the identity lands in `FEDERATED_IDENTITY` for the application to turn into its own session.
`claimsMappers.keycloak()`, `.auth0()`, `.entra()` and `.paths()` of `@leyyo/security` read the
grants of each issuer into one shape; `tokenGrants.of(ctx)` hands them to `loadPermissions` only
when the IAM trusts them.

```ts
passportSignIn.use('acme', new OAuth2Strategy({ ..., state: true, pkce: true }, verify));

@Controller('/auth')
class SignInController {
  @Get('/acme') start(ctx: HandlerContext) { return passportSignIn.authenticate('acme', ctx); }
  @Get('/acme/callback') async back(ctx: HandlerContext) {
    const { user } = await passportSignIn.authenticate('acme', ctx);
    // issue the application's own session or token
  }
}
```

**What it brings.**

- Every Passport strategy, on every server provider, with no session middleware or store.
- A state no other site and no other instance can forge or replay.
- One reading of Keycloak, Auth0 and Entra ID grants; the token never becomes the IAM by accident.
- A token with too many Entra ID groups fails loud instead of reading as "no groups".

**security-u26** security-t266, security-t267, security-t268, security-t269, security-t270,
security-t271, security-t272, security-t273, security-t274, security-t275, security-t276,
security-t277, security-t278, security-t279, security-t280

## The context of a call made for a user (2026-12-25)

**Situation.** A checkout service exchanges the user's token (RFC 8693) and calls the orders
service with it. The tenant and the locale it propagates in `baggage` must reach the orders
service, though a browser that sends the same header with its own user's token must not be believed.

**In NestJS.** Nothing reads or judges `baggage`; a middleware copies the headers it finds, whoever
sent them.

**What Leyyo offers.** `SECURITY_TRUSTED_ACTORS=checkout`: a verified user's token whose current
actor (`act.sub`) is `checkout` brings the baggage of its call. Every other user's token leaves it
out.

**What it brings.**

- The context follows the user's call through the services, with one setting and no code.
- The call stays the user's: permissions, `@RequireM2m` and `@AllowM2m` work as before.
- Off until services are named; earlier actors of the chain and people who act for people bring
  nothing.

**security-u314** security-t311, security-t312, security-t313

## An administrator picks a permission from a list (2026-12-30)

**Situation.** A role gets its permissions in an admin screen. Typed by hand, `voucher:confrim` is
saved without a word and the user is still refused.

**In NestJS.** The guards read free texts from metadata. Teams keep a seed file of permissions next
to the code and forget to change one of the two.

**What Leyyo offers.** Every service tells the central application what it checks when it starts:
permissions, roles, groups, scopes and gates, with the routes and the fields behind each
(`accessCatalog`, `security.declared`).

**What it brings.** The screen offers a list with "opens `POST /vouchers/:id/confirm`" next to each
name, and a grant that no service asks for any more can be found.

**security-u435** security-t431, security-t432, security-t433, security-t434

## `@ApiKey` per route (planned, todo [6])

**What Leyyo plans.** Where the key is read (`{ in: 'header' | 'query' | 'cookie', name }`) as an
option of the route, feeding the OpenAPI security scheme of doc-mono as well, so it is never
written by hand in the document.

**security-u27**

## Basic only over TLS (planned, todo [7])

**What Leyyo plans.** A Basic request that did not come over TLS is refused, judged by the
trusted `Forwarded` / `X-Forwarded-Proto` of the core (TLS ends at the ingress); a developer
machine gets only a warning. A password in clear on the wire is never accepted by mistake.

**security-u28**
