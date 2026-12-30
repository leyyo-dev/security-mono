# Design

Why the security packages are built as they are. The use cases are `docs/use-cases.md`; the open
work is in `docs/todo.md` of leyyo/common-mono (`## security`).

## The `security` provider area

Decided on 2026-11-11 (one handler instead of a callback per decorator) and built on 2026-11-22
(security-4). It follows the leyyo `prv` rule like every other pluggable integration.

| Part                     | Where                     | What                                                                           |
| ------------------------ | ------------------------- | ------------------------------------------------------------------------------ |
| area `security`          | `@leyyo/security`         | defined with `provider.defineArea`; one provider (`multiple: false`)           |
| `SecurityProvider`       | `@leyyo/security`         | the abstract provider: one method per decorator that needs code                |
| `SecuritySetup`          | `@leyyo/security`         | the setup class; area method `.security({ defaultSchemes, schemes })`          |
| `PlainSecurityProvider`  | `@leyyo/security`         | tech `plain`: no scheme of its own, only those of `.security({ schemes })`     |
| `JwtSecurityProvider`    | `@leyyo/security-jwt`     | tech `jwt`, `native` jose: the `jwt` scheme; `.jwt(...)` of `JwtSecuritySetup` |
| `basicAuth.scheme(...)`  | `@leyyo/security-basic`   | a scheme given to a provider, not a provider of its own                        |
| `apiKeyAuth.scheme(...)` | `@leyyo/security-api-key` | the same for API keys                                                          |

### One method per decorator

Every decorator `@X` that needs code has exactly one method `x` (camelCase of its name), with the
decorator's values as arguments: `loadPermissions`, `loadSubject`, `hasPermission`,
`denyPermission`, `hasRole`, `denyRole`, `hasGroup`, `denyGroup`, `facet`, `recordSubject`,
`verifyBinding`. Three lists are not one decorator each: `schemes()` (the schemes `@Authenticate`
chooses from), `gates()` (gates of the provider next to the `@GateHandler` methods) and
`isMachine(claims)` (`@AllowM2m`, `@RequireM2m`).

- The `has`/`deny` methods answer whether the caller holds the names; the decorator turns it into
  pass or refuse, and lets an accepted machine pass the `has` rules (`@AllowM2m`). A `deny` method
  asks its `has` method by default, so a product overrides one method to change both.
- A deny must never pass because nothing was read (2026-11-27, security-199): the default `deny`
  methods throw `leyyo.security.auth.grants-not-loaded` when the caller is authenticated
  (`AUTH_SCHEME`) and the list they read was never written, and `@LoadPermissions` writes every
  list (a left-out one empty), so "missing" means "never loaded". A `has` rule needs no such
  check: a missing list refuses.
- The field rules fail closed instead (2026-11-27, user's decision): `fieldAccess` catches
  `grants-not-loaded` of a `@Deny*` field rule and denies the field, hidden on read and a 403
  (`FieldAccessDeniedError`) on write, and warns once per call with the authentication scheme, no
  personal id (the writers would mask a `sub`; the correlation id ties it to the call) and no
  grants. `ReadCaller` on a `@Public` route reads a caller without grants when the provider has
  no `loadPermissions` or IAM is down; a 500 there would take a public page down for every
  signed-in visitor. An endpoint rule guards the whole call, so it stays a 500: a
  misconfiguration there must be loud.
- The field rules read the call (2026-11-27, security-198): leyyo/core always passes the caller's
  three lists to `fieldGuard`, and `fieldAccess` answers every other token from the active call,
  so a provider reading the claims or an IAM snapshot decides a field as it decides an endpoint.
  Only the call's own caller reads the call (security-220, 2026-12-14): a caller given for another
  viewer (an export, a mail to a colleague) is judged by its own three lists alone; core passes the
  call's lists as they are, so `fieldAccess` tells them apart by identity.
- The defaults are the comparisons of names Leyyo always had (`PERMISSIONS`, `ROLES`, `GROUPS`).
  The engines (`permissionEvaluation`, `fieldAccess`, `tokenChecks`) use them also without a
  provider, so the field rules work in a service that attached none.
- Four methods have no default: `loadPermissions`, `loadSubject`, `recordSubject`,
  `verifyBinding`. When their decorator is used and the provider does not override them, the start
  fails (`leyyo.security.provider.missing-hook`); `securityArea.answers` tells by comparing the
  method with the one of `SecurityProvider.prototype`.
- `loadPermissions` answers `{ permissions, roles, groups }` or `false`; the decorator writes the
  lists it is given. It never writes the context itself, so the answer can be cached and tested as
  a value (the signature part of security-3).
- `@LoadPermissions` and `@LoadSubject` stay checks, not enrichers (security-3, option B, the user
  2026-12-16): an enricher of the core runs before every check of its stage, so it could not wait
  for `@Authenticate`, and it has no failure, while a `false` answer is a 403. Only the writing is
  replaceable: `permissionLoad.setApply` and `subjectLoad.setApply`, once and before the lock (as
  `setCallback` of the core), the default kept as `defaultApply` for a replacement to call.
  `ReadCaller` writes through the same apply. `SUBJECT` moved to `subject-load.ts` with it.

### What it replaced

| Before                                                    | Now                                                                     |
| --------------------------------------------------------- | ----------------------------------------------------------------------- |
| `securityHooks.install()`                                 | attaching a provider (`onAttach` fills `fieldGuard`, `permissionCheck`) |
| `jwtAuth.install()`, `jwtAuth.settings`, `jwtAuth.verify` | `JwtSecurityProvider.create().jwt(...)`, `settings`, `verify`           |
| `jwtAuth.useRevocation(...)`                              | overriding `isSessionRevoked`, `isTokenRevoked`                         |
| `basicAuth.install(verify)`, `apiKeyAuth.install(verify)` | `.security({ schemes: { basic: basicAuth.scheme(verify) } })`           |
| `authSchemes.register`, `authSchemes.useDefaults`         | `.security({ schemes, defaultSchemes })`; `authSchemes` is internal     |
| `registry.get(LoadPermissions).setCallback(...)`          | `loadPermissions`                                                       |
| `registry.get(LoadSubject).setCallback(...)`              | `loadSubject`                                                           |
| `permissionEvaluation.use(...)`                           | `hasPermission`, `denyPermission`                                       |
| `facetResolution.use(...)`                                | `facet`                                                                 |
| `recordAccess.useSubject(...)`                            | `recordSubject`                                                         |
| `tokenChecks.useMachineTest`, `useBindingVerifier`        | `isMachine`, `verifyBinding`                                            |

`recordAccess.useApplier` stays: it is the mark of the store's package (`@leyyo/security-entity`)
that applies the conditions, not an answer of the security provider. `gates.register` and
`@GateHandler` stay for the application's own gates.

### Fixed callbacks

The security middleware is defined with `callback`, not `defaultCallback`, so `setCallback` is
refused (`leyyo.core.middleware.callback-set`). The provider is the one way to plug in an answer;
two places that set security can never fight, and a decorator never runs a callback the provider
does not know about.

### Customizing by inheritance only

A product's provider extends `JwtSecurityProvider` (and its setup `JwtSecuritySetup`, for its own
method such as `.acme({ url })`). An application that changes one answer extends the provider in
the same way, about eight lines with `static create`. There is no `.security({ hooks })` option:
one way keeps the start checks exact (the overridden methods are the answers) and keeps a product's
answers from being half replaced by an application (the user, 2026-11-22, P3).

`JwtSecurityProvider`'s constructor takes `(name, options, tech = 'jwt')`, so a provider built on
it names its own technology (`acme`) while `provider.get(JwtSecurityProvider)` still finds it.

### The `.jwt(...)` options

`prv.2.3` asks the technology method to take the library's own options. jose has no options
object of its own beyond those of `jwtVerify`, which Leyyo owns entirely (issuers, audiences,
algorithms, the clock tolerance, the types). So `.jwt(...)` takes the settings of the `jwt`
scheme (`Partial<JwtAuthConfig>`), over `SECURITY_JWT_*`; code wins, as `jwtAuth.settings` did.

### Start checks

| Check                                                                                                                         | Error                                   |
| ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `@Authenticate` used (class, method, pipeline), no provider                                                                   | `leyyo.security.provider.none`          |
| a scheme name, or a default scheme in use, the provider lacks                                                                 | `leyyo.security.auth.unknown-scheme`    |
| a scheme name given by the provider and by `.security()`                                                                      | `leyyo.security.auth.scheme-set`        |
| `@LoadPermissions`, `@LoadSubject`, `@AuthorizeQuery` / `@AuthorizeRecord`, `@RequireBoundToken` without their method         | `leyyo.security.provider.missing-hook`  |
| a permission, role or group rule without `@LoadPermissions` in its chain (groups exempt when `groupsFromToken()`)             | `leyyo.security.auth.no-grants`         |
| a gate of the provider registered by the application too                                                                      | `leyyo.security.gate.gate-set`          |
| a rule on the caller (any middleware tagged `security`, but one tagged `secures-itself`) without `@Authenticate` in its chain | `leyyo.security.auth.no-authentication` |

Without a provider at all and no security decorator in use, nothing fails: leyyo/core warns once
at start (`leyyo.core.security.none`, "no security layer").

### The hooks of leyyo/core

`onAttach` of the area fills `fieldGuard` and `permissionCheck` once; they ask the attached
provider on every call, so a provider attached again in a test finds them filled. The decorators
and engines read the provider with `provider.find(SecurityProvider)` when they run, never a copy
made at attach.

## The caller of a public call (graphql-210, 2026-11-26)

`@Public` drops the security middleware (the handler compiler of leyyo/core by the tag
`opens-security`, and GraphQL for an operation of public resolvers only), so `@Authenticate`
never ran there and a field rule (`@CanView({ role: ['staff'] })`) hid the field from the staff
too. `ReadCaller` reads the caller of such a call.

- A check of this package, not tagged `security`, so `@Public` keeps it; it never refuses (it
  answers `true`). Its `after` is `@Authenticate` and `@LoadPermissions`: where they run, the call
  already has `AUTH_SCHEME` and it does nothing, so a credential is never verified twice on HTTP.
  On GraphQL it runs at the operation, before a resolver's own `@Authenticate`, which verifies again
  in its fork; only an operation with a resolver of its own `@Authenticate` pays it.
- It reads only a call that carries a credential of the default schemes (`authSchemes.isPresent`).
  An accepted one writes what `@Authenticate` writes; when the provider answers `loadPermissions`
  it loads the grants too. A credential the schemes refuse is a call without a caller (a `debug`
  line), not a 401: the endpoint is public, and a stale token of a browser must not lock a visitor
  out of it. A failing `loadPermissions` (IAM down) leaves the caller without grants (a `warn`
  line); the public call goes on.
- The lifecycle extension of `@Authenticate` adds it to the global `pipeline` at the bootstrap
  stage, before the bootstrap hooks where the servers compile their handlers and after the app's
  own `pipeline.use(...)` calls, once. One copy for HTTP, GraphQL and every other context with a
  caller, in the place that already reads the caller. A runtime given a `PipelineSettings` of its
  own (tests) adds it there: `settings.use(registry.get(ReadCaller))`.
- leyyo/core is not changed: its handler compiler keeps dropping the middleware tagged `security`.

## A renewed token (review 12b-38, 2026-12-02)

A WebSocket connection authenticates again with a new token before the old one expires (`auth` of
`@leyyo/websocket`): the handlers of `@OnAuthenticate` run in the connection's context, where the
fields of the first token sit. The `jwt` scheme wrote only the claims a token has, so a renewed
token without `sid`, `act`, `azp` (or a groups claim) kept those of the old one: a session ended by
the renewal, or an impersonation it dropped, went on. Now every verified token writes all of
`caller.userId`, `clientId`, `sessionId`, `actorId` and, with `SECURITY_JWT_GROUPS_CLAIM`, `GROUPS`:
a missing claim clears the field when the context holds one (`caller.set(name, undefined)`), and
leaves it unset in a fresh call. A refused renewal closes the connection (websocket-mono, same
finding). Test: security-t219.

## The tenant of a call (caller-507, 2026-12-30)

`caller.tenantId` is the one place of the organization a call belongs to. It is written only from a
verified credential: the claim named by `SECURITY_JWT_TENANT_CLAIM`, or `tenantId` of the verifier's
answer of `api-key` and `basic`; never from a header. The setting is empty by default, because each
identity provider names the claim its own way and a wrong guess would split or mix organizations in
silence. A claim that is no single text refuses the token instead of counting as none: the calls
without a tenant share one scope. All three schemes write the identity through
`callerWriter.identify`, which clears what the credential does not say. With no claim named the
`jwt` scheme leaves the field alone, for an application that writes it itself.

## Revocations from the center (security-399, 2026-12-30)

- The list lives in the memory of each pod, not in Redis: it is asked on every verified token, and
  it is short, since a revocation ends with the last token it touches. The center keeps the list
  that counts and answers it at every start.
- `isSessionRevoked` and `isTokenRevoked` stay the application's own; the `jwt` scheme asks the hub's
  list besides them, not in their default answer, so an override cannot switch it off unseen.
- One of a wrong shape is an `error`, not a `warn`: what it meant to revoke stays accepted.
- Off by default, like every command of the hub.
- `grants` is not kept: it only calls `dropGrants`. Leyyo caches no grants itself.

## The list of what an application checks (security-400, 2026-12-30)

- Read from the planned chain of each handler (`middlewareChains`), not from the decorators alone:
  `@Public`, the class and `pipeline.use` change what is asked, and a list that is wrong about them
  misleads who grants.
- The path of a route comes from the server's own endpoints (`callEndpointTool.sourced`, matched by
  `handler`), so this package knows no route decorator.
- No setting turns it on: the transport is its consumer, as for the call endpoints.
- Lazy classes are not loaded for it (that would undo their point); they are named in `unread`, and
  the list goes up again, one second after the first of them loads.

## The params of `KeySetUnavailableError` (security-202, 2026-12-14)

`jwksUrl`, `kid` and `status` stay public params. Every transport answers a 5xx whose class is not
`isShown` hidden (`toErrorResult` of leyyo/core: the hidden name and message, no params), so they
reach no client; moved to `$sensitive` they would leave the log too, where the operator needs the
address of the key set that failed. Decided by the user on Claude's recommendation.

## Federated sign-in and the grants of a token (security-5, 2026-12-18)

Layers 3 and 4 of a call's security (the IAM notes of 2026-11-09): federated sign-in, and the
grants an identity provider embeds in its tokens, handed to the IAM. Sign-in pages are not Leyyo's
business; only the server side is built.

- **Passport strategies, not Passport.** `@leyyo/security-passport` runs a strategy the way
  `passport.authenticate` does (a copy of it with `success`, `fail`, `redirect`, `pass`, `error`)
  on an Express-like request made from `HTTP_REQUEST`, so every Passport strategy works on every
  server provider, Fastify, Koa, Hono and the function platforms included. Passport core, its
  `req.login` and `serializeUser` are not used: the application turns `FEDERATED_IDENTITY` into
  its own session or token. The package has no runtime dependency on Passport; a strategy is any
  object with `authenticate`.
- **The state in a cookie, not a session store.** A strategy's `req.session` (the `state`, the
  PKCE verifier, the nonce) is read from and written to one cookie, encrypted with A256GCM under a
  key of `SECURITY_PASSPORT_SECRET` (`dir` JWE of jose): no store to run and share, any instance
  takes the callback, and the client can neither read nor change it. `HttpOnly`, `SameSite=Lax`
  (the callback is a top-level `GET`; `none` for a `form_post`, always `Secure`), `Secure` but on
  a local run, 10 minutes. A cookie that does not decrypt or expired reads as no state, so the
  strategy refuses the callback itself (`state` mismatch). The cookie is deleted once the strategy
  emptied its session.
- **Errors.** `fail` and the identity provider's refusals (`AuthorizationError`, `TokenError` of
  `passport-oauth2`) are `SignInFailedError` (401); any other error, and a step longer than
  `SECURITY_PASSPORT_TIMEOUT_MS`, is `SignInUnavailableError` (502): the provider failed, not the
  user.
- **Claims mappers read; the IAM decides.** The JWT default never turns token claims into
  `PERMISSIONS`, `ROLES` or `GROUPS` (decided 2026-11-11). `claimsMappers` read Keycloak, Auth0,
  Entra ID or any claims (`paths`) into `IssuerGrants` (`{ issuer, permissions, roles, groups }`),
  chosen by `iss` (`.security({ claimsMappers })`, or an override of `claimsMapper(issuer)`), and
  `tokenGrants.of(ctx)` gives them to the provider's `loadPermissions`. They are read from
  `AUTH_CLAIMS` when asked, once per set of claims (a `WeakMap`), so a renewed token is read
  again and nothing new has to cross to an isolated worker (its grants are carried already).
  Keycloak's client roles are named `<client>:<role>` but those of `ownClient`, so two clients'
  roles never mix; an Entra ID token with a groups overage is a developer error, never "no groups".

## Rules that secure their route by themselves (2026-12-23)

Reported by the comparison repo (nvl-t291, nvl-t1005): `@Public()` next to `@VerifyWebhook` of
`@leyyo/webhook-receiver`, as its README says, stopped the start with
`leyyo.security.auth.no-authentication` once `@leyyo/security` was loaded; without `@Public()` the
same.

- **The cause.** `callerRules` of `security.ts` takes every middleware tagged `security` of every
  package for a rule that reads the authenticated caller, minus a list of this package's own
  exceptions (`@Public`, the skips, the gates, the policies). `@VerifyWebhook` is tagged
  `security` (so the HTTP server counts its route as secured) and was on no list.
- **What a signature is.** A route whose call is verified by a signature authenticates the sender
  of the call by that rule and has no user: nothing writes `AUTH_CLAIMS`, and nothing on the route
  reads them. `@Public()` says "no user is authenticated here"; it drops the security of the app
  and the class, never a rule written on the method (`planMiddleware` of `@leyyo/core`), nor a
  rule tagged `secures-itself` of any level (`@leyyo/core` 2.0.277, 2026-12-24: before, a
  method's `@Public()` dropped a self-securing rule of its class and left the route silently
  open), so the signature is still checked. A self-securing rule on the class with `@Public()` on
  a method starts and is checked without a user (security-t289); the peer floor of `@leyyo/core`
  is `^2.0.277` for it.
- **The marker.** `@leyyo/core` already has the notion: the tag `secures-itself` ("checks the
  caller without a security layer", `securityNeeds`, common-1378). The start check now leaves such
  a rule out, so `@Public()` + a self-securing rule starts, and so does the rule alone
  (security-t286, security-t287). No new tag and no list of foreign FQNs in this package.
- **Foreign rules without the marker stay refused** (security-t288): a rule tagged `security`
  makes its route count as secured (`leyyo.http.unsecured-route`), so one that reads a caller
  nobody authenticated would be an open route that looks closed. For a rule of another package
  the `fix` of the error now names both ways: `@Authenticate` in the chain, or the tag
  `secures-itself` on its definition when it verifies the caller by itself. Decided by proposal
  (2026-12-23).
- **Not refused: a self-securing rule under `@Authenticate` without `@Public()`.** The route then
  asks for the signature and a user, and a sender that only signs gets 401. It is not a start
  error, since a sender may carry both (an internal service that signs and sends its token); the
  README says to put `@Public()` on a webhook of an application that authenticates every route.
  Decided by proposal (2026-12-23).

## The baggage of an exchanged user token (2026-12-25, user's decision)

A service that calls for a user with an exchanged token (RFC 8693) sends a user's token, so the
receiver left out the `baggage` it propagated. `SECURITY_TRUSTED_ACTORS` names the services whose
exchanged tokens bring it: the `sub` of the outermost `act` claim is compared with the list.

- Empty by default: who may set the context fields of a call is the application's decision.
- An `act` claim alone is not enough: a person may act for another one, and whoever makes the call
  writes its headers.
- Actors nested in `act` are ignored: RFC 8693 4.1 lets only the current actor count for access
  decisions.
- Only `propagation.trustCaller` follows from it. `isMachine` stays false, so the machine rules
  (`@AllowM2m`, `@RequireM2m`, `@DenyM2m`) see a user's call.
- `azp` is not used in place of a missing `act`: the user's own token carries the client too, so a
  user could send it with a baggage of their own.

## The records in the fields of a record (2026-12-25)

Behaviour change, decided by the user on 2026-12-25: `@Authorize` checks also the records in the
fields its record class names. Before, only the record of the answer was checked, and a handler that
loaded a relation the caller may not see sent it.

- **Dropped or refused.** A denied record is dropped from a list. A single field cannot be emptied:
  `null` or a missing key would break its type, and the caller would read "has no owner" where there is
  one. So the nearest entry of a list above it goes instead (decided by the user on 2026-12-25: one
  denied `owner` must not refuse a whole list of orders), and an answer without such an entry, or
  under `list: 'deny'`, is refused. The mark spreads from the denied records up to the entries, once
  per object, so circles and records met on two paths end. The caller is not told that rows are
  missing; the security log says it once per field and answer. The ways out are a DTO without the
  field, a query that loads less, or `others`.
- **One walk, in `record-walk.ts`.** It reads what leaves, not what is loaded: by the output type
  first (a field it drops, a view, a field rule), by the declared type of a field for plain
  objects, by the class for instances. So a DTO without `owner` is a way out though the entity has it.
- **Asked together.** The walk collects the records first, then their rules run at the same time, 256
  at most: enough for a rule that batches by tick, and an end to what one answer asks of a store. Once
  per object and policy. Two objects of the same row are two records: a policy may read any field,
  and two reads of a row need not hold the same ones. The policy API has no bulk question.
- **A type made from a record class.** A utility type in a type expression and a class made by a mapped
  type are decided by the policy of their base. The core has no public question for the base of a
  mapped class, so `mapped-bases.ts` reads it from the class's contract key (`contractNames`). A
  record that lacks a field of its class is given to the rules through a proxy that notes what they
  read; one that was read denies the record, since a rule must not decide on what a type left out.
- **A type that extends one in `types.json`.** An interface DTO and an `@Infer` class have no prototype
  to follow, so the `extends` of their record is read, through aliases and utility types, circles
  included. A type that nothing defines is a developer error: it could be a record with a policy.
- **A union in the output** is read as all its members: which one the core picks depends on
  `@Discriminator` and `variants`, and a wrong guess would skip a record that leaves.
- **Copies only where needed.** An answer without a denied record goes out as it came. Otherwise the
  objects on the way to a dropped one are copied with their class; the handler's own are never written.
- **Where it works.** `@Authorize` is only for routes that read, so an HTTP `GET` and a GraphQL query,
  field or subscription get it. WebSocket, gRPC, MQTT, MCP and event handlers, and every write, cannot
  carry `@Authorize` (`leyyo.security.policy.authorize-write`): their answers are not checked, neither
  the record nor what is in it. `policy.can`, `authorize` and `filter` decide the record they are given,
  nothing in it; `@AuthorizeQuery` and `@AuthorizeRecord` filter in the store and check no relation.
