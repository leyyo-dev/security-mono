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
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security

The security of a Leyyo service: the security decorators, record policies and field rules. The
values of the caller (`AUTH_CLAIMS`, `PERMISSIONS`, `ROLES`, `GROUPS`, ...) and the hooks other
packages ask (`permissionCheck`, `fieldGuard`) stay in `@leyyo/core`; this package fills them
once a security provider is attached.

## Setup

```bash
npm install @leyyo/core @leyyo/security
```

The application attaches one security provider at startup, before handlers are compiled; it
answers every security decorator that needs code. Attaching it also makes `fieldGuard` and
`permissionCheck` of leyyo/core answer from this package.

```ts
import { JwtSecurityProvider } from '@leyyo/security-jwt';

JwtSecurityProvider.create()
  .jwt({ issuers: ['https://id.leyyo.dev'], audiences: ['orders'] })
  .security({ defaultSchemes: ['jwt'] })
  .attach();
```

A service without JWTs attaches `PlainSecurityProvider` with the schemes it needs; the provider of
an IAM product extends `JwtSecurityProvider` (see "Security provider").

The field rules then answer in both directions: responses leave out the fields the caller may not
see (`fieldGuard.viewerOf`), and `fieldGuard.authorizeWrite(cls, previous, input)` of leyyo/core
refuses a write the caller may not make with `FieldAccessDeniedError` (403). The entity
repositories of `@leyyo/entity` call it before they write; it checks only a caller's call (HTTP,
GraphQL, WebSocket, gRPC, or an authenticated event), so jobs and events of other services write
as the system.

A hand-written handler is covered too (common-1726): `@leyyo/server` marks the input of a `POST`
as `create` and of a `PUT` or `PATCH` as `change`, and the handler's input pipeline asks
`fieldGuard.authorizeInput` before the handler runs. Without the record it judges by the write
alone: on `create` a field given a value is set; on `change` one given a value is updated and one
given `null` is cleared. The type of the field decides whether it can be cleared: a `null` reaches
the check only when the type takes it (`role?: Role | null`). On a type without it
(`role?: Role`) the input pipeline of leyyo/core reads the `null` as left out and drops it, so
nothing changes and no rule is asked, also under `@DenyClear`. `@CanUpdate({ role: ['admin'] })`
on `role` alone now refuses a customer who sends `{ "role": "admin" }` in a `PATCH` (403). A field
without a rule stays open; a store checks the precise change against the record again.

The rules see the whole call, not only the grants: leyyo/core hands the caller's permissions,
roles and groups, and every other token (`AUTH_CLAIMS`, an IAM snapshot of the provider) is read
from the active call, so a `denyPermission` that reads the claims decides a `@DenyView` field as it
decides `@DenyPermission`. A caller given outside a call has only its grants.

The write check goes into nested DTOs too: a field typed as a DTO (`Address`), a list of them
(`Address[]`) or a record of them (`Record<string, Address>`), with `| undefined` or not, is
checked against the rules of the nested class. A nested value is written whole, so a nested field
left out of it counts as cleared; a list is compared by index, a record by key. A denied nested
field is named by its path in the error: `desk.pay`, `team.1.pay`, `byCity.izmir.pay`.

A field without a rule is open by default. A class can deny instead (nvl-1017):
`@FieldAccess({ default: 'deny' })` refuses every operation of a field that no `Can*` rule allows,
for every caller, so a `creditCents` added later without a rule is left out of the answers and
refused on a write (403) until a rule opens it, as CASL refuses a field it has no rule for. Only an
allow rule or a `@Facet` opens such a field; a key (`@Key` and its aliases) and a field read from
the path of the route (`@Path`, the id of `PATCH /customers/:id`) stay open, since they address the
record and are not written; a rule put on such a path field still holds (security-t384,
security-t385).
`SECURITY_FIELD_ACCESS_DEFAULT=deny` makes it the default of every class of the application, and
`@FieldAccess({ default: 'open' })` opens one class again. Deny is not the default: it would
refuse the fields of every DTO that has no rules at all (security-t292 to security-t294).

What the open default leaves out is told at start: a class with field rules whose other fields have
none gets one developer warning with their names (`leyyo.security.field.unruled`), so a
`creditCents` added next to a guarded `role` is named before a customer writes it. Keys and path
fields are not named, and a class that says its default with `@FieldAccess`, `deny` or `open`, is
not asked about (security-t389, security-t390).

**Behaviour change (2026-12-25):** a type made from a class (`PickType(Employee, ...)`,
`Partial<Employee>`, an interface that extends it) keeps the field rules, the facets and the record
markers of the fields it has (security-t379, security-t381); before, it had none and `salary` went
out to everybody. Its permissions are asked on the `@Resource` of the class that wrote them, unless
the type has its own (security-t380). `@FieldAccess` holds in such a type too, though other
decorators of a class stay behind: a `creditCents` hidden in `Account` is hidden in
`PickType(Account, ...)`. In an `IntersectionType` each field follows the class it comes from, and a
`@FieldAccess` of the type itself wins (security-t382, security-t383).

## Decorators

| Kind           | Decorators                                                                                                             |
| -------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Authentication | `@Authenticate`, `@CheckIssuer`, `@CheckAudience`, `@RequireScope`                                                     |
| Permissions    | `@LoadPermissions`, `@HasPermission`, `@DenyPermission`, `@HasRole`, `@DenyRole`, `@HasGroup`, `@DenyGroup`            |
| Records        | `@Policy`, `@Allow`, `@Deny`, `@LoadSubject`, `@Authorize`                                                             |
| Fields         | `@CanView`, `@CanSet`, `@CanUpdate`, `@CanClear`, `@DenyView`, `@DenySet`, `@DenyUpdate`, `@DenyClear`, `@FieldAccess` |
| Open           | `@Public` (re-exported from leyyo/core)                                                                                |

The operations of the field rules are the literal `FieldOperation` (`FieldOperationItems`:
`view`, `set`, `update`, `clear`), registered as `leyyo.security.FieldOperation` with its texts.

Each has its stereotype (`stereotypes` of leyyo/core): the middleware is `check:security`
(`interceptor:security` for `@Authorize`, `enricher:security` for an enricher), a `@Policy` class
is a `policy` (suffix `policy`, it wins over `service`), the field decorators are `access`.

The security middleware runs in the contexts whose calls carry a caller: `http`, `graphql`, `ws`,
`grpc`, `mqtt`, `mcp` (the tools of an MCP server, `@leyyo/llm-mcp`) and `event` (security-t113,
security-t265).

## Security provider

The `security` area of leyyo/core holds one provider (the leyyo `prv` rule), the object that
answers the decorators: one method per decorator that needs code, named after it. A method with a
default works without being overridden; a method without one must be overridden when its decorator
is used, or the start fails (`leyyo.security.provider.missing-hook`). A security decorator in use
without a provider fails the start too (`leyyo.security.provider.none`). The callbacks of the
decorators are fixed: `setCallback` cannot replace them, so the provider is the one way in.

| Decorator                                              | Method                                                            | Default                                           |
| ------------------------------------------------------ | ----------------------------------------------------------------- | ------------------------------------------------- |
| `@Authenticate`                                        | `schemes()`, with the schemes of `.security({ schemes })`         | none of its own                                   |
| `@LoadPermissions`                                     | `loadPermissions(ctx)`: `{ permissions, roles, groups }`, `false` | none: required when used                          |
| `@LoadSubject`                                         | `loadSubject(ctx)`: the subject, `false`                          | none: required when used                          |
| `@HasPermission`, `@DenyPermission`, `permissionCheck` | `hasPermission(action, resource, scope)`, `denyPermission(...)`   | names in `PERMISSIONS`; deny asks `hasPermission` |
| `@HasRole`, `@DenyRole`, `@HasGroup`, `@DenyGroup`     | `hasRole(roles, scope)`, `denyRole`, `hasGroup`, `denyGroup`      | names in `ROLES` / `GROUPS`; deny asks has        |
| `@Facet`                                               | `facet(question)`                                                 | closed                                            |
| `@AuthorizeQuery`, `@AuthorizeRecord`                  | `recordSubject(question)`                                         | none: required when used                          |
| `@Gate`                                                | `gates()`: gates by name, next to `@GateHandler`                  | none                                              |
| `@AllowM2m`, `@RequireM2m`                             | `isMachine(claims)`                                               | `sub` equal to `azp` / `client_id`                |
| `@RequireBoundToken`                                   | `verifyBinding(ctx, cnf)`                                         | none: required when used                          |

`loadPermissions` answers what IAM grants; the decorator writes each list it is given to
`PERMISSIONS`, `ROLES` and `GROUPS`, a list left out as empty (the groups a scheme wrote from the
token stay). The field rules (`role`, `group`,
`permission`) ask the same methods as the endpoint rules, so the two never disagree (security-t172, security-t48).

A misspelt name of `@HasRole('admn')` starts and refuses every caller, the right ones too. An
application that knows its names declares them once, by declaration merging, and a name that is
not one of them does not compile (TS2345) in `@HasRole`, `@DenyRole`, `@HasGroup` and `@DenyGroup`
(security-t290, security-t291):

```ts
// src/security-names.ts of the application
import type { RoleItems } from './role.ts';

declare module '@leyyo/security' {
  interface SecurityNames {
    roles: (typeof RoleItems)[number]; // 'admin' | 'clerk' | 'guest'
    groups: 'staff' | 'partners';
  }
}
```

Without `SecurityNames` every text is taken, as for names that come from an IAM the code does not
know; each of the two lists may be declared alone. `RoleName` and `GroupName` are the types the
rules take. The names are checked by the compiler only: nothing is checked at the start, so a name
built at run time (``@HasRole(`${area}:admin` as RoleName)``) is the developer's to keep right.

`@LoadPermissions` and `@LoadSubject` stay checks (a `false` answer is 403), but how their answer
is written into the call is replaceable, once, during the setup (before the lock):
`permissionLoad.setApply((ctx, grants) => ...)` and `subjectLoad.setApply((ctx, subject) => ...)`.
The default apply (`permissionLoad.defaultApply`, `subjectLoad.defaultApply`) writes what is
described above, and `SUBJECT`; a replacement calls it to keep that and writes more (security-t251,
security-t252, security-t253). The rules read `PERMISSIONS`, `ROLES`, `GROUPS` and `SUBJECT`, so a
replacement that leaves one out leaves its rules without it. `ReadCaller` writes the grants of a
public call through the same apply.

```ts
import { permissionLoad } from '@leyyo/security';

permissionLoad.setApply((ctx, grants) => {
  permissionLoad.defaultApply(ctx, grants);
  ctx.set(TENANT_ROLES, grants.roles ?? []);
});
```

| Class                   | Package               | Schemes                                      |
| ----------------------- | --------------------- | -------------------------------------------- |
| `PlainSecurityProvider` | `@leyyo/security`     | only those of `.security({ schemes })`       |
| `JwtSecurityProvider`   | `@leyyo/security-jwt` | `jwt`, and those of `.security({ schemes })` |

A provider of a product (an IAM client) extends `JwtSecurityProvider` and overrides the methods of
its IAM; its setup class extends `JwtSecuritySetup` to add its own method. To change one answer in
an application, extend the provider in the same way; there is no second way to plug in an answer.

```ts
class AcmeSecurityProvider extends JwtSecurityProvider {
  static override create(name?: string): JwtSecuritySetup<AcmeSecurityProvider> {
    return new JwtSecuritySetup(name, (o, n) => new AcmeSecurityProvider(n, o, 'acme'));
  }

  override async loadPermissions(ctx: HandlerContext): Promise<CallerGrants> {
    return iam.grantsOf(caller.userId); // cached by the IAM client
  }
}

AcmeSecurityProvider.create()
  .jwt({ issuers: [ISSUER] })
  .attach();
```

## Testing secured routes

`TestSecurityProvider` of `@leyyo/security/testing` tests secured routes without a JWT. Its `test`
scheme reads the identity of a call from `Authorization: Test <credential>`, which
`TestSecurityProvider.header(identity)` makes (the base64url of the identity's JSON), or takes the
identity of `.test({ identity })` when the call carries none; `@LoadPermissions` and
`@LoadSubject` answer from it:

```ts
import { TestSecurityProvider } from '@leyyo/security/testing';

TestSecurityProvider.create()
  .test({ identity: { sub: 'u1', permissions: ['orders:read'], roles: ['clerk'] } })
  .attach();

await fetch(`${origin}/orders`, {
  headers: TestSecurityProvider.header({ sub: 'u2', permissions: [] }),
}); // 403
```

An identity has `sub` (written to `sub` of `AUTH_CLAIMS`), `claims`, `permissions`, `roles`,
`groups` and `subject` (the policy subject; `@LoadSubject` answers 403 without it). A credential
that is not the JSON of an identity is `CredentialsInvalidError`. Since it lets a call be anyone,
the provider attaches only in `test` (Vitest sets `NODE_ENV=test`), in `development` and on a
developer machine (`IS_LOCAL`); elsewhere, and where no environment is stated, `attach` fails with
`leyyo.security.test-provider-outside-tests`.

An application that attaches its own provider (a JWT one, in a bootstrap hook) keeps it in its
tests; a test gives a role without a token by attaching the test provider as a stand-in first, in
the `setup` of the test application (nvl-1036). The application's `.attach()` then attaches
nothing and returns the stand-in (`Provider.isStandIn` of leyyo/core), as `overrideGuard` of NestJS
replaces a guard (security-t297, security-t298):

```ts
const app = vitestKit.useTestApp({
  setup: () => {
    TestSecurityProvider.create()
      .test({ identity: { sub: 'u-1', roles: ['manager'] }, isStandIn: true })
      .attach();
  },
});
// a call without a token is the manager; TestSecurityProvider.header({ roles: ['mechanic'] }) is 403
```

Without `isStandIn` the application's provider is refused as a second one
(`leyyo.core.provider.already-defined`), as in production.

## Authentication schemes

`@Authenticate('jwt', 'api-key')` takes the one credential the call carries among the schemes it
lists; a bare `@Authenticate()` uses the `defaultSchemes` of the provider (`['jwt']` unless
`.security({ defaultSchemes })` names others). A call with none gets 401
(`leyyo.core.UnauthorizedError` with `params.middleware`), one with credentials of two schemes
`MultipleCredentialsError` (400); an invalid credential fails with the scheme's error and never
falls through to the next scheme (security-t101). The scheme writes `AUTH_SCHEME`.

Every 401 of `@Authenticate`, for no credential or for one a scheme refused, tells the client how
to sign in: it carries `WWW-Authenticate` with the challenges of the schemes it tried, comma-joined
in their order (`Bearer, Basic realm="api", charset="UTF-8"` for `@Authenticate('jwt', 'basic')`).
A scheme gives its challenge with `challenge()`: `jwt` asks with `Bearer`, `basic` with `Basic`
and its realm; `api-key` has no standard challenge and adds none, nor does a scheme without
`challenge`. When none of the schemes has one, the 401 carries no `WWW-Authenticate`. The header
is set with `errorHeaders` of `@leyyo/core`, beside the error, so it never shows in the body or
the logs (security-t231); the HTTP server writes it.

**API documents.** A scheme may describe itself as an OpenAPI Security Scheme Object
(`document()`): `jwt` as `{ type: 'http', scheme: 'bearer', bearerFormat: 'JWT' }`, `basic` as
`{ type: 'http', scheme: 'basic' }`, `api-key` as `{ type: 'apiKey', in, name }` of where it reads
the key. At start the package gives `securityDocs` of `@leyyo/core` the described schemes and,
per handler, the schemes its `@Authenticate` accepts (the method's, else the class's, else the
application's; the defaults for a bare one), so `@leyyo/doc-openapi` writes
`components.securitySchemes` and each operation's `security` without them being passed by hand
(security-t250).

The schemes come from the provider: `jwt` of `JwtSecurityProvider`, and those given to its setup,
`.security({ schemes: { basic: basicAuth.scheme(verify), 'api-key': apiKeyAuth.scheme(verify) } })`
of `@leyyo/security-basic` and `@leyyo/security-api-key`, or an own `{ extract, verify, challenge? }`. A name
given twice is a `DeveloperError` (`leyyo.security.auth.scheme-set`). At start every
`@Authenticate` and the default schemes it uses are checked: a scheme name without a scheme is a
`DeveloperError` (`leyyo.security.auth.unknown-scheme`).

The verifiers of `api-key` and `basic` compare secrets with `secretMatcher`, in constant time:
`equals(given, known)` for a configured secret, `equalsHash(given, storedHash)` and `hash(key)`
(SHA-256, hex) for API keys kept hashed. Passwords of users are kept with a password hash
(argon2, bcrypt, scrypt), never with `hash`; its library compares them.

The schemes read the credential from `CALL_REQUEST` of `@leyyo/core`, the caller's request on
any transport: the request of an HTTP or GraphQL call, and for a WebSocket message the upgrade
request of its connection (`@leyyo/websocket`), verified again for each message, so a token that
expired or was revoked while the connection is open fails from the next message on; the metadata
of a gRPC call (`@leyyo/grpc`); the headers of a broker message (`@leyyo/broker`) and of a queue
job (`@leyyo/queue` 2.0.59 or later), verified when it is handled, so a job without a valid token
fails like a refused call. An own scheme reads it the same way.

## Revocations from the center

A token stays valid until it expires, so a session an administrator ended goes on in every service
that only checks signatures. With `SECURITY_CAN_REVOKE_FROM_HUB=true` and a transport on the hub of
`@leyyo/core`, the central application tells every pod what it took back:

| Channel                | Direction               | Data                                             |
| ---------------------- | ----------------------- | ------------------------------------------------ |
| `security.revoked`     | down, every pod         | `{ service?, kind, id, until?, reason?, by? }`   |
| `security.revocations` | asked when a pod starts | `{ service }`, answered `{ revocations: [...] }` |

| `kind`    | `id`      | What a pod does                                                                      |
| --------- | --------- | ------------------------------------------------------------------------------------ |
| `session` | the `sid` | refuses every token of the session with `TokenRevokedError` (401), until `until`     |
| `token`   | the `jti` | refuses that token, until `until`                                                    |
| `grants`  | the user  | calls `dropGrants(userId)` of the security provider, so the next call asks IAM again |

- `until` is the `exp` of the last token it can touch (ISO 8601); needed for `session` and `token`.
  The pod forgets the revocation 5 minutes after it (security-t428). An access token of 10 minutes
  keeps the list short.
- The channel is listened to before the state is asked, and the state is added to what was heard,
  so a pod that starts misses none (security-t425). The central application therefore answers every
  revocation whose `until` has not passed. A pod that was cut off from the hub hears what it
  missed only when it is sent again; sending one twice is safe.
- Every message is signed like the others of the hub (`HUB_VERIFY_KEY`); in production the hub does
  not start without a key, and a message without a valid signature is dropped (security-t426).
- When the hub cannot be reached at start, the pod runs and asks again in the background: tokens
  are accepted by their signature until then.
- A provider that caches what `loadPermissions` answers overrides `dropGrants(userId)`; the default
  does nothing, since without a cache every call asks IAM.
- A pod keeps at most 100 000 sessions and 100 000 tokens; past it those that end soonest go, with
  an `error` in the log (security-t429).
- The WebSocket connections of a revoked session or token close by themselves, on every pod
  (`@leyyo/websocket`, through `revocationSignal` of `@leyyo/core`; security-t436).
- `revocations.onRevoked((r) => ...)` hears each one on every pod, to close what else a session has open.

The `jwt` scheme asks the list by itself, besides `isSessionRevoked` and `isTokenRevoked` of your
provider (security-t430). A scheme of your own asks `revocations.isRevoked('session', sid)`.

## The list of what an application checks

An administrator grants permissions by name, so the names have to come from the code. With a
transport on the hub of `@leyyo/core`, the service sends them up as `security.declared` when it
starts (security-t433), and again after a lazy class was loaded (security-t434):

```ts
import { accessCatalog } from '@leyyo/security';

accessCatalog.list();
// [{ kind: 'permission', name: 'confirm', resource: 'voucher',
//    endpoints: [{ handler: 'VoucherController.confirm', context: 'http',
//                  method: 'POST', target: '/shop/vouchers/:id/confirm' }], fields: [] }, ...]
```

- The kinds are `permission`, `role`, `group`, `scope` and `gate`. `isDenied` marks one whose holder
  is refused (`@DenyPermission`, `@DenyView`); `fields` names the fields a rule opens or closes.
- Of a handler it is what really runs: with the checks of its class and of `pipeline.use`, without
  those `@Public` drops (security-t431). An HTTP route has its method and path; the other
  transports give the handler and its context.
- A permission asked in code (`permissionCheck.has('export', 'report')`) shows in no decorator; add
  it: `accessCatalog.add({ kind: 'permission', name: 'export', resource: 'report' })`.
- The declaration is `{ service, checks, gates, unread }`: `gates` are those the service has, which a
  grant may carry; `unread` are the lazy classes not loaded yet, so the list says when it is not
  whole.
- `leyyo list permission` gives the same from the sources, without running anything.

It holds names only, no user and no grant, and nothing is read or sent without a transport.

## Permissions

`@HasPermission` and `@DenyPermission` ask `permissionEvaluation`, and so does `permissionCheck` of
leyyo/core. Under `@Resource('voucher')` a value is an action on that resource:

```ts
@Resource('voucher')
class VoucherController {
  @HasPermission('confirm') // voucher:confirm or glo:confirm in PERMISSIONS, by default
  confirm(): void { ... }
}
```

Permission names are `<scope>:<action>`: `glo:` for every service, a project group for the
services of that group, an entity for one entity. In code `this:<action>` stands for the project
group of the service, whatever the `@Resource`, so the code stays the same in every service of the
group while IAM and the token hold the full name:

```ts
@HasPermission('this:set-immutable') // gateway:set-immutable in gateway-service and gateway-manager
```

The group is `systemInfo.project` of `@leyyo/core`: `"leyyo": { "project": "gateway" }` of the
service's package.json, else the `{name}` of the `{name}-mono` it is built in (the build writes it
into `dist/leyyo.summary.json`, which the running image reads; `@leyyo/build` 2.0.68 or later). Without one, a `this:` permission is a
`DeveloperError` (`leyyo.security.permission.no-project`) when the decorator is applied, at start.
`permissionEvaluation.resolve('this:sync')` gives the full name (`gateway:sync`); `hasPermission` of
the provider gets the action and the group as its resource.

The default compares names in `PERMISSIONS`; the provider of a product overrides `hasPermission`
(and `denyPermission`), reading what it needs from the call.
The `permission` values of the field rules (`@CanView`, `@DenyView`, ...) are decided the same
way, with the `@Resource` of the DTO or record class.

The permission, role and group rules need an authenticated caller. At start every one of them
must have `@Authenticate` in its chain, as far as it is known there: the app
(`pipeline.use(registry.get(Authenticate))`), the class or the method, with `@Public` dropping the
app (on a class) or the app and the class (on a method); a rule on a class needs it on the class
or the app. Otherwise it is a `DeveloperError` (`leyyo.security.auth.no-authentication`).

The check takes every security rule of every package (a middleware tagged `security`) for a rule
on the caller, but one that says it secures its route by itself: the tag `secures-itself` of
`@leyyo/core` next to `security`, as `@VerifyWebhook` of `@leyyo/webhook-receiver`,
`@PaymentWebhook` of `@leyyo/payment-http` and `@SmsReports` of `@leyyo/sms-http` have it. Such a
rule verifies the sender of the call by a signature and reads no user, so it needs no
`@Authenticate` (security-t286 to security-t289):

```ts
// The app authenticates every route: pipeline.use(registry.get(Authenticate))
@Post('/github')
@Public() // no user on this route: drops the app's (and the class's) @Authenticate
@VerifyWebhook({ scheme: 'github', secrets: () => [config.get(HooksConfig).githubSecret] })
@Input(PushEventDto)
@Output('undefined')
@Status(204)
github(input: PushEventDto): void {}
```

- `@Public()` drops the security of the app and the class, never a rule written on the method,
  nor a rule tagged `secures-itself` of any level (`@leyyo/core` 2.0.277 or later): the signature
  is still checked, and a forged call answers 401. So with `@VerifyWebhook(...)` on the
  controller, `@Public()` on one of its methods takes away only the user that `@Authenticate`
  asks for; that route is not open (security-t289). `@Skip` of such a rule is refused at start
  (`leyyo.core.middleware.skip-security`): a route that must be open goes into a class without
  the rule, or the rule goes on each route that needs it.
- Without `@Public()` the route starts too. Where `@Authenticate` is on the app or the class it
  stays on the route, which then asks for the signature and a user: a sender that only signs gets 401. So a webhook of an application that authenticates every route carries `@Public()`.
- A security rule of your own that verifies its caller by itself says so in its definition:
  `tags: ['security', 'secures-itself']`. Without the tag it needs `@Authenticate` in its chain,
  and the `fix` of the error names the tag.

They read the grants, so they need `@LoadPermissions` in their chain too, found the same way;
otherwise the start fails with `leyyo.security.auth.no-grants` (a `@Has*` rule would refuse every
caller, a `@Deny*` rule let every caller through). The group rules are exempt when the provider
writes the groups from the token (`groupsFromToken()`, `true` for `JwtSecurityProvider` with
`SECURITY_JWT_GROUPS_CLAIM`). After `@LoadPermissions` no list is missing: a list
`loadPermissions` leaves out is written empty (the groups keep what the token gave). An endpoint
deny rule whose default answer meets an authenticated caller whose list was never written throws
`leyyo.security.auth.grants-not-loaded` (500) instead of reading it as empty (security-t208). A `@Deny*` field
rule in the same state denies the field instead: it is left out of the answer, and a write of it
is refused with the 403 of `FieldAccessDeniedError`; the call logs one `warn` with the
authentication scheme (no personal id; the correlation id ties it to the call). So a `@Public` page whose signed-in visitor has no grants (no `loadPermissions`, IAM down)
still answers. Without a caller (anonymous, outside a call) there is nothing to deny.

A `@Public` endpoint (or GraphQL operation) needs no credential, but the field rules still see a
caller who sends one: `ReadCaller`, which the start adds to the app's `pipeline`, reads it there
without ever refusing. A credential the schemes refuse is a call without a caller; the grants are
loaded when the provider answers `loadPermissions`. A pipeline of your own (a test) adds it with
`settings.use(registry.get(ReadCaller))`.

## Claims

Any claim of the verified credential (`AUTH_CLAIMS`, JWT or another scheme) can be required:
`@AllowClaim('tier', 'gold', 'platinum')`, `@DenyClaim('env', 'sandbox')`,
`@RequireClaim('employee_no')`, `@CheckClaim('age', (v) => typeof v === 'number' && v >= 18)`.
Values are compared strictly; a list claim matches when one element does; a claim is read by its
whole name first (`https://acme.example/tier`), then a dotted name reaches a nested one
(2026-12-24: before, a namespaced name was only read as a path, so its `@DenyClaim` never refused;
security-t301), taking the longest name first at every level, so
`https://acme.example/address.country` is `country` of the claim `https://acme.example/address`
(2026-12-25: before, such a rule found nothing and its `@DenyClaim` never refused; the paths of
`claimsMappers` read the same way; security-t318, security-t319); a missing claim fails (`@DenyClaim` passes). Values are OR-ed, decorators AND-ed;
`@SkipClaim('tier')` cancels the class rule of one claim on a method. The errors are
`ClaimRequiredError` and `ClaimDeniedError` (403), with the claim name, never its value (security-t230).

`claimTexts.of(value)` reads the text values of a claim the way the checks do: a text alone or the
texts of a list, empty texts and other types left out; schemes such as `@leyyo/security-jwt` use it
for their own claims.

## Grants in the token

Some identity providers put the caller's grants into the token: Keycloak its realm and client
roles (`realm_access`, `resource_access`), groups and the permissions of a requesting party token
(`authorization.permissions`), Auth0 its RBAC `permissions`, Entra ID its app `roles` and
`groups`. A claims mapper per issuer reads them into one neutral shape; nothing is written to
`PERMISSIONS`, `ROLES` or `GROUPS` on its own (the token is not the IAM). The provider hands them
over in `loadPermissions` when it trusts them, or merges them with its own:

```ts
import { claimsMappers, tokenGrants } from '@leyyo/security';

class AcmeSecurityProvider extends JwtSecurityProvider {
  // ... static create, constructor
  override loadPermissions(ctx: HandlerContext): CallerGrants | false {
    return tokenGrants.of(ctx) ?? false; // { issuer, permissions, roles, groups }
  }
}

AcmeSecurityProvider.create()
  .jwt({ issuers: [KEYCLOAK, AUTH0] })
  .security({
    claimsMappers: {
      [KEYCLOAK]: claimsMappers.keycloak({ ownClient: 'orders' }),
      [AUTH0]: claimsMappers.auth0({ rolesClaim: 'https://acme.example/roles' }),
    },
  })
  .attach();
```

| Mapper                                  | Permissions                                     | Roles                                                                       | Groups                       |
| --------------------------------------- | ----------------------------------------------- | --------------------------------------------------------------------------- | ---------------------------- |
| `keycloak(options)`                     | `authorization.permissions`: `<rsname>:<scope>` | `realm_access.roles`; `resource_access.<client>.roles` as `<client>:<role>` | `groups` (`groupsClaim`)     |
| `auth0(options)`                        | `permissions` as they are (`read:orders`)       | the namespaced `rolesClaim` of an Action                                    | the namespaced `groupsClaim` |
| `entra()`                               |                                                 | `roles` (app roles)                                                         | `groups` (object ids)        |
| `paths({ permissions, roles, groups })` | the claims named, whole or as a dotted path     |                                                                             |                              |

Keycloak options: `clients` (the clients read, all by default), `ownClient` (its roles keep their
bare name), `clientRolesAs: 'permissions'`, `hasRealmRoles: false`, `groupsClaim`. An Entra ID
token with too many groups (the overage claim `_claim_names`) is a `DeveloperError`
(`leyyo.security.claims.groups-overage`), never a caller without groups: a deny rule on a group
would let its members through (security-t269). A provider that knows its identity provider overrides
`claimsMapper(issuer)` instead of the option. `tokenGrants.of(ctx)` is `undefined` without
claims, an `iss` or a mapper of it, and is read again for a renewed token (security-t266 to
security-t271).

## Token checks

Rules on the claims of the token, each 403 with its own error:

| Decorator                                            | Passes when                                                               | Error                               |
| ---------------------------------------------------- | ------------------------------------------------------------------------- | ----------------------------------- |
| `@AllowOwnAudience()`                                | `aud` names this service (`SECURITY_RESOURCE_ID`)                         | `AudienceNotAllowedError`           |
| `@AllowClient('web', 'mobile')`                      | the client (`azp`, else `client_id`) is listed                            | `ClientNotAllowedError`             |
| `@DenyM2m()`                                         | the token is of a user, not a machine                                     | `MachineTokenDeniedError`           |
| `@RequireM2m()`                                      | the token is of a machine (a service), not a user                         | `UserTokenDeniedError`              |
| `@DenyDelegation()`                                  | the token has no `act` (RFC 8693)                                         | `DelegationDeniedError`             |
| `@RequireAcr('medium')`                              | `acr` is at least this level of `SECURITY_ACR_LEVELS` (`low;medium;high`) | `AuthLevelTooLowError`              |
| `@RequireAmr('mfa', 'hwk')`                          | `amr` has one of the methods (RFC 8176)                                   | `AuthMethodRequiredError`           |
| `@MaxAuthAge(300)`                                   | the sign-in (`auth_time`) is at most this many seconds old                | `AuthTooOldError`                   |
| `@RequireBoundToken()`                               | `cnf` has `jkt` (DPoP) or `x5t#S256` (mTLS) and the proof holds           | `TokenNotBoundError`                |
| `@RequireAuthorizationDetails('payment_initiation')` | `authorization_details` (RFC 9396) has an entry of the type               | `AuthorizationDetailsRequiredError` |

`@SkipTokenCheck('audience', 'acr')` cancels families of the class on a method. A machine token
is one with `sub` equal to the client (`azp`, else `client_id`); one without `sub` only when
`SECURITY_IS_SUBLESS_MACHINE=true` (off by default, so a user's token of an identity provider
that leaves `sub` out never passes `@AllowM2m` or `@RequireM2m`), unless the provider overrides `isMachine`;
a call without claims (not authenticated) is never a machine (security-t132, security-t130). `verifyBinding(ctx, cnf)` of the
provider checks the DPoP proof or the client
certificate; `@RequireBoundToken()` needs it, since a `cnf` claim alone proves nothing: without a
verifier the route fails at start, and a call that still reaches it fails with a `DeveloperError`
(`leyyo.security.provider.missing-hook`, 500). A `@RequireAcr` level that
`SECURITY_ACR_LEVELS` does not have is a `DeveloperError` (`leyyo.security.token.unknown-acr`): when
the decorator runs if the config is loaded, else at start, else on the call; it never passes (security-t123).
`@AllowM2m()` lets a machine token pass the
permission, role and group rules (a calling service has no user's rights); on the same target it
conflicts with `@RequireAcr`, `@RequireAmr` and `@MaxAuthAge`, at startup. `@RequireM2m()` makes
a route for services only: a user's token is refused, whatever it is granted; it does not skip
the permission rules (add `@AllowM2m()` for that) and conflicts with `@DenyM2m`, `@RequireAcr`,
`@RequireAmr` and `@MaxAuthAge`.

A machine token also decides whose W3C `baggage` the call takes: when `@Authenticate` (or
`ReadCaller` on a public route) verifies one, the context fields the calling service propagated
are read into the call (`propagation.trustCaller` of `@leyyo/core`) and its errors list the
services it went through. A user's token, or none, leaves the baggage out, whatever the network;
only a transport told to trust its network (`SERVER_IS_BAGGAGE_TRUSTED`,
`PROPAGATION_TRUSTED_KINDS`) takes it without a token.

A service that calls on behalf of a user with an exchanged token (RFC 8693) sends a user's token
too, so its baggage is left out as well. Name the services you trust with it:

```sh
SECURITY_TRUSTED_ACTORS='checkout;pricing' # empty by default
```

The baggage is taken when the `sub` of the token's outermost `act` claim is in the list
(security-t311); actors nested in it are earlier ones and decide nothing (security-t312). Only the
baggage changes: the call stays the user's, so `@RequireM2m` refuses it and `@AllowM2m` skips no
permission rule (security-t313). List only services: a person who acts for another one has an
`act` claim too. It needs an identity provider that writes `act` into the exchanged token; without
the claim the baggage stays out.

## Gates

A gate is a named condition of the call (work hours, a recent MFA, a second approver), never free
code in the data: `@GateHandler('work-hours')` on a public method of an injectable registers it
at start, or when the unit of a lazy class loads (security-t245), before the unit's `@Gate`s are
checked (or `gates.register(name, (q) => ...)`; security-t55). `@Gate('work-hours', 'mfa-recent')` runs gates
on an endpoint after the permissions are loaded; all must pass, else `GateClosedError` (403) with
the first closed one. A grant may carry gates too: the product's evaluator asks
`gates.passes(names, scope, action, resource)` for each allowing grant. A gate is synchronous: it
reads the call (claims, permissions, what an enricher loaded). An unknown gate is a
`DeveloperError` (`leyyo.security.gate.unknown`), at start for `@Gate`, when asked for a grant.

## Policies

`@Authorize('read')` checks the handler's result with the `@Policy` of its record class (or
`{ record: Order }` for plain objects): a record must be allowed (`PolicyDeniedError`, 403), a
list is filtered (`list: 'deny'` refuses it as a whole).

It checks after the handler ran, so it is only for routes that read: an HTTP `GET`, a GraphQL
query, field or subscription. On any other endpoint (a `POST`, `PUT`, `PATCH` or `DELETE`, a
mutation, a WebSocket message, a gRPC method, a listener) the write would commit before the 403,
so the start fails (`DeveloperError` `leyyo.security.policy.authorize-write`). There, check the
record before the handler: `@AuthorizeRecord('update')` (below), or `policy.authorize(action,
record)` in the handler before the write. A list behind `POST .../filter` reads, but its method
says nothing of that: filter it in the query with `@AuthorizeQuery('see')`.

**Behaviour change (2026-12-24):** another wrapper (`{ items, total }`, `{ data: [...] }`,
`pagination: null`) is refused with the `DeveloperError` `leyyo.security.policy.unknown-wrapper`
when the record class is known (`{ record }` or the output type) and has `@Field`s: none of them is
in the answer, or it has a list of objects the class does not name. Before, the wrapper was checked
as one record, so a `@Deny` on a field never fired and the records went out unchecked
(security-t299, security-t300).

**Behaviour change (2026-12-25): the records in the fields of a record are checked too.** A
`parent?: Order`, `children: Order[]`, an `owner: Customer` with a policy of its own, or an instance
of such a class in a field typed `unknown` went out as the handler loaded it. Now each is checked at
any depth, also below a class without a policy (security-t347):

| Where the denied record is                                    | What happens                                                                                                |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| in a list, a `Set`, a `Map` or a `Record<string, Order>`      | it is dropped (security-t348)                                                                               |
| in a single field (`owner`, `parent`) or a tuple              | the nearest entry above it that stands in a list, a `Set`, a `Map` or a `Record` is dropped (security-t367) |
| the same, with no such entry above it (one record answered)   | the answer is a 403                                                                                         |
| anywhere, with `list: 'deny'`                                 | the whole answer is a 403                                                                                   |
| in a field the output type, a field rule or a view leaves out | nothing: it does not leave (security-t351)                                                                  |

- **Which entry goes.** The innermost one: of `orders[].lines[].product` with a denied product the line
  goes and the order stays (security-t368); of `orders[].owner` the order goes, from the list of the
  answer, the `items` of a page or a stream too. A page answers `more` in place of `total`, as for a
  record denied itself. A list may so be shorter than the caller expects, and the caller is not told
  why: the security log names the field and the ways out, once for an answer (security-t371). A
  mistake of the developer (`leyyo.security.policy.unknown-wrapper`) still fails the whole answer.
- **By which rule.** The policy of the record's own class, for the same caller and the same action as
  the endpoint: under `@Authorize('export')` the policy of `Customer` needs an `@Allow('export')` too,
  otherwise it denies. A class without a policy passes, and what is in it is checked. A plain object
  is told by the type of its field (a union by the fields and the literals of its members); in a
  field typed `unknown` it counts when it has the fields of the record class of the answer or of the
  record that holds it. The field rules of a nested record (`@CanView`) hide as they do at the top.
- **A type made from a record class** is decided by the policy of that class: `Partial<Customer>`,
  `Pick`, `Omit`, `Required`, `MergePatch`, `ReplaceFields`, and a class made by `PickType(Customer, ...)`,
  `PartialType`, ..., unless it has a policy of its own (security-t361). When such a record does not
  hold a field, because the type leaves it out or though `Customer` requires it, and a rule reads it,
  the rule would decide on `undefined`: the record is denied then, as in the table, whatever the rule answers
  (security-t362). The `$hint` of the 403 and the security log name the field. So load what the rules
  read (the output type still drops it), or vouch for the field. An optional field that the type
  keeps and the record does not hold reads as `undefined`, as in a `Customer` itself, and so does a
  property without `@Field`: it cannot be told from one that is not there.
- **A type that extends a record class** is decided the same way when only `types.json` knows it: an
  interface DTO or an `@Infer` class whose record extends `velo.Customer`, `Omit<velo.Customer, 'note'>`
  or an alias of one (security-t373). With several such parents every policy is asked, and a policy of
  its own comes before all of them; a parent without a policy changes nothing (security-t374). The
  check trusts `types.json`: a field type or a parent that nothing defines, as when the file is missing,
  fails the answer (500, `leyyo.security.policy.unknown-type`, security-t375), but an `extends` that a
  stale file does not have yet cannot be seen. Let the CI run `leyyo extract --check`.
- **The record of the answer itself** needs a policy of its own class or of a class it extends in
  source: for a class made by `PickType`, or a type that only `types.json` says extends one,
  `@Authorize`, `policy.for`, `can`, `authorize` and `filter` fail with
  `leyyo.security.policy.missing`, at the call and not at the start (security-t376).
- **Under the output type `object`** a field that a rule or a view would hide is checked as well: an
  older `@leyyo/core` sends a class instance there with every field.
- **A union in the output type** drops only a key that none of its members has; a key of any of them is
  checked, whichever member the output picks (security-t365).
- **Nothing of the handler is changed.** What holds a dropped record is sent as a copy of the same
  class; an ORM entity keeps its children (security-t349).
- **Each record is asked once** in an answer, by identity: a hundred orders that share one customer
  object ask its policy once (security-t352). There is no bulk question: up to 256 rules of an
  answer run at the same time, so a rule that reads a store can collect the reads of a tick itself, in
  batches of at most 256. After the first error no more start (security-t366). A rule must
  not wait for the rule of another record: once 256 wait, the one they wait for never starts. A
  loader that also flushes per tick is fine; one that flushes only on a count above 256 hangs.
- **The error** is the `PolicyDeniedError` (403) of the nested record. The field (`lines[].owner`) and
  the ways out are in its `$field`, `$hint` and `$fix` and in the security log; they stay on the
  server, so the caller learns of no record there (security-t356).
- **The ways out:** load into the field only what the caller may see; answer a DTO without it; or
  vouch for it in the handler, `@Authorize('read', { others: ['owner'] })`: everything in that field
  then goes out unchecked, instances too (security-t355). That is the difference to a key the class
  does _not_ name, where `others` only says "this is no record": an instance of a class with a policy
  there is still refused. `others` names fields of the records of the answer, not of the ones inside
  them; for `lines[].owner` vouch for `lines`.
- A GraphQL query is checked with every relation its resolver loaded, also one the client did not
  select: load relations in field resolvers, each with its own `@Authorize`.
- Deeper than 64 levels, as deep as the output pipeline casts, the answer is refused.

**Behaviour change (2026-12-25):** every record of an answer is checked, whatever wraps it. The
elements of a list are records themselves: `[{ parcel }]`, `{ items: [{ parcel }], pagination }`, a
list in a list, and a key the class does not name that holds a record or a list of objects at any
depth (`{ state, data: { items: [...] } }`) are refused as unknown wrappers. The records of a `Set`,
the values of a `Map` and the records of a stream (an `async *` handler) are checked one by one: they
are filtered, or end the answer with the 403 (`list: 'deny'`); any other iterable is refused. All of
them went out unchecked when `{ record }` named the class (security-t315 to security-t317). A record
class without `@Field`s cannot be told from a wrapper, so give it its fields.

A plain object under a key the class does not name counts as a record too when it has every required
field of the record class (one whose type does not take `undefined`), or a field that a field rule
can hide (`@CanView`, `@DenyView`, `@Facet`, a default of `deny`): `{ state, crate: {...} }`, also
as an element of a list, and any key beside `items` that holds one (`first`, `others`, one inside
`pagination`) are refused (security-t323, security-t343). An instance of the record class is searched
under the keys it does not name in the same way: `Object.assign(new Crate(), row, { crate })`, also
without `{ record }`, by its own class (security-t342). With `{ record }`, an answer that is an
instance of another class with a policy is refused as well. An object that only shares a field name
with the record passes: `owner: { id, name }`, `address: { city, state }`, `facets: [{ id, count }]`
(security-t326); for a class without a required field one shared name is enough (a field typed
`unknown` is not required). An instance of the
class always counts, and so does one of another class with a policy (`customer: new Customer()`). An
object of any class is read by what of it can leave: its own values, and the answer of its `toJSON`
(security-t339; the output `object` sends the answer, every other output the own values), so a `Date`, a `Decimal`, an `ObjectId`, a `URL` or a money class passes
(security-t341). A result, or an element of a list, with a `toJSON` is replaced by its answer before
the check (security-t340); a DTO with a `toJSON` is refused there, since its fields and pipes need
the instance. When a key holds no record though it looks like one, name it: `@Authorize('read', {
record: Order, others: ['owner'] })` (security-t327); its plain objects go out unchecked. An
instance of a class with a policy in it, and a value nested deeper than 8 levels, are still refused.
The keys of a record are not searched when the output type is the record class itself, its list or its
page (`@Output(Order)`, `Order[]`, `Page<Order>`), since the output drops every key the class does not
name (security-t345); they are for any other type, and for a class that keeps undeclared keys
(`@AllowExtraProperties`; security-t346).
When the answer is a record with more in it, give its own class as the record (`{ record:
OrderDetail }`) or add the field to the class. A Node stream whose reader leaves before the first record
is destroyed (security-t324).

A list answer `{ items, pagination }` is a list too: its `items` are checked and its `pagination`
answers without `total`, which would count the records the caller may not see (also on the other
pages, which a filter after the read never sees; security-t82, security-t83). It says `more` instead, the field of lists that
don't count (`more` of the handler is kept; otherwise it is read from `offset`, the records read
and `total`). Where an exact `total` is needed, filter in the query with `@AuthorizeQuery`.

## Interface DTOs

A DTO written as an interface or a type alias (a shape: `leyyo extract` writes its record into
`src/assets/leyyo/types.json`) has no class in source; `@leyyo/core` makes one at its first use.
Field rules and policies reach it as they reach a class.

Field rules go into `defineShape`, keyed by the fields of the interface; a field the caller may
not see is left out of the answer, at the top level of the output and nested in another shape or
in a class DTO (security-t256, security-t257):

```ts
defineShape<OrderDto>('velo.OrderDto', {
  cost: [CanView({ role: ['buyer'] })],
  note: [DenyView({ group: ['contractors'] })],
});
```

A policy names the shape by its FQN. The FQN is matched when the shape's class is made, never at
the decoration, so the policy may load before `defineShape` and before the shape's first use:

```ts
@Policy('velo.OrderDto')
class OrderDtoPolicy {
  @Allow('read')
  buyer(order: OrderDto, subject: PolicySubject): boolean {
    return order.buyerId === subject.userId;
  }
}
```

A handler returns plain objects for an interface output, so `@Authorize` checks a plain record as
the record its output type names: `@Output('velo.OrderDto')`, `'velo.OrderDto[]'`,
`'velo.OrderDto | undefined'`, a generic answer such as `'velo.Page<velo.OrderDto>'`, or, without
`@Output`, the handler's signature in `types.json` (security-t258, security-t261). An instance of a
class is still checked by its own class. Where the output type names no record with a policy
(`'object'`), name it: `@Authorize('read', { record: 'velo.OrderDto' })`; in code,
`policy.for<OrderDto>('velo.OrderDto').can('read', row)`. An FQN that no class and no record of
`types.json` has is a `DeveloperError` (`leyyo.security.policy.unknown-record`) on the check; a
plain record whose output names no policy stays `leyyo.security.policy.missing` (security-t260).
The FQN of a `@Policy('velo.OrderDto')` is checked at start already (`policy.verify`, also for a
unit loaded later), so a typo fails the start, naming the policy (security-t264).

## Record markers

Metadata of record classes, for the record checks and list filters a product provides (see
`@AuthorizeQuery` / `@AuthorizeRecord`): `@Owner()` (the owner, never denied), `@Parent()` (the
parent record), `@Classification()` (compared with the clearance), `@Boundary('location')` (a
business object of a model; a fact of the record, never an actor) on fields, and
`@ContainsRecord(Task)` (or `@ContainsRecord(() => Task)`) on a class that may be the parent of other
records (security-t89). `recordMarking.of(Project)` gives the fields by marker, with those of parent classes; a
marker on two fields (or a boundary model twice) is a `DeveloperError`
(`leyyo.security.record.marker-twice`). The markers are facts the record rules trust, so the store guards them
on the writes of a caller (`@leyyo/entity`): changing one needs the permission `set-marker`
(`glo:` or the entity's FQN), an insert takes the caller as its owner when it gives none (another
owner needs `set-marker`), and a parent must be a record the caller may see.

## Record rules

`@AuthorizeQuery('see')` on an endpoint: its lists and reports read only the records the caller may
act on with the action, filtered in the query so `limit`, `offset` and `total` stay right.
`@AuthorizeRecord('update')`: its reads of one record find only such a record (a hidden one is not
found, 404), and so do its writes: a hidden record is not updated, replaced, trashed, recovered or
removed (404), and a record is not stored where the caller could not see it (an insert or an
update outside its boundaries or classifications, 403). The package of the store applies them
(`@leyyo/security-entity` of leyyo/entity-mono for `@leyyo/entity`); a call without the decorator (a job, an event
without a token) is not filtered.

`recordAccess.conditions(action, cls)` builds the conditions from the markers of the class and the
caller that `recordSubject({ action, cls, markers })` of the provider gives
(`'all'`, `'none'` or a `RecordSubject`: `user`, ACL `tokens`, `allowParents`, `denyParents`,
`classifications`, `boundaries` as terms):

- the owner (`@Owner`), or: the record's allow tokens empty, overlapping the caller's or
  inherited from an allowing parent (`inheritLineage`), and no overlap with its deny tokens or a
  denying parent (`lineage`);
- the classification (`@Classification`) among the caller's;
- the boundaries (`@Boundary`) inside one of the caller's terms (OR of terms, AND of models).

A class without record markers is filtered too: `recordSubject` is asked (`'none'` reads no
record) and the ACL tokens apply; only the owner, the classification and the boundaries need
their markers. The ACL fields are `_auth.allowTokens`,
`_auth.denyTokens`, `_auth.inheritLineage` and `_auth.lineage` by default
(`RecordAccessConfig`, `SECURITY_RECORD_*`); `@leyyo/security-entity` indexes them as lists on
every record collection. At start an `@AuthorizeQuery` or `@AuthorizeRecord`
without a provider that answers `recordSubject` (`leyyo.security.provider.missing-hook`) or a
package applying them
(`leyyo.security.record.no-applier`) fails.

## Facets

A field marked `@Facet('salary')` is decided by data, not by rules in code: `facetResolution` asks
`facet({ facet, operation, cls, resource, scope })` of the provider, for `view`, `set`, `update`
and `clear`. By default, and without a provider, a facet is closed; the
`@Deny*` rules of the field still win.

**Behaviour change (2026-12-24):** the field rules (`@Can*`, `@Deny*`, `@Facet`, `@FieldAccess`) hold
in an application without a security provider too: they are switched on at start, and a caller without grants gets the fields none of them allows left out.
Before, a service whose routes were all `@Public()` answered and took such fields
(security-t303).

User groups come with the permissions (`@LoadPermissions`), never from the token by default, so
the group rules run after loading them (security-t112, security-t232). `permissionCheck.has(action, resource)` answers from the
permissions of the call, named `<resource>:<action>` or `glo:<action>`; `this:<action>` asks for the
project group.

## Isolated workers

A class marked `@Lazy() @Isolated()` of `@leyyo/core` runs each call in a worker thread of its own
(an isolated route of `@leyyo/server`, a queue job, a listener's message). The security provider,
its keys and its IAM never go into a worker (common-1683, decided by the user on 2026-12-02;
security-t226, security-t227):

- The HTTP server authenticates the caller of an isolated route on the main thread, with
  `@Authenticate` (tag `authenticates`) and `@LoadPermissions` (tag `loads-grants`), before the
  worker starts; a refused caller never starts one (server-t458). Only what the caller proved crosses:
  `AUTH_SCHEME`, `AUTH_CLAIMS`, `PERMISSIONS`, `ROLES`, `GROUPS` and the caller's ids, never
  `AUTH_TOKEN` (security-t226).
- In the worker, with no provider attached, the area answers from that caller through a stand-in
  of the main thread's provider (`CarriedSecurityProvider`, internal): `@Authenticate` passes for a
  caller the main thread verified in one of the route's schemes (else 401), `@LoadPermissions`
  takes the carried grants, the permission, role and group rules, the field rules and
  `permissionCheck` give the default answers on them.
- What the main thread's provider answers itself cannot be asked in the worker: an override of
  `hasPermission`, `denyPermission`, `hasRole`, `denyRole`, `hasGroup`, `denyGroup`, `isMachine` or
  `facet` is refused there (`leyyo.security.isolated.answer-on-main`, security-t227) instead of
  answered by the default, which could let a deny pass. The main thread hands its workers which
  answers those are (`isolated.$leyyo.defineHandover('leyyo.security', ...)`), with its default
  schemes and `groupsFromToken`.
- What needs the provider itself fails closed in a worker: `loadSubject` (`@LoadSubject`,
  `@Authorize`), `recordSubject` (`@AuthorizeQuery`, `@AuthorizeRecord`) and `verifyBinding`
  (`@RequireBoundToken`) are `leyyo.security.isolated.main-thread-only`; `@LoadPermissions` without
  carried grants is `leyyo.security.isolated.grants-not-carried`. Make those checks on the main
  thread, in a class that is not isolated, and call the heavy work through its handle.
- A worker whose main thread has no provider has no stand-in either: a security decorator there
  fails as without a provider (`leyyo.security.provider.none`).
- A replaced apply (`permissionLoad.setApply`) is state of the module, and a worker imports only
  the module of its class, never the application's setup. So:
  - On the main thread the apply of the setup writes the grants of an isolated route, but only the
    keys listed above cross into the worker; anything else the apply writes (`TENANT_ROLES` of the
    example) is not there.
  - In the worker, `@LoadPermissions` of the class writes the carried grants again through the
    worker's own apply: the default one, unless the class's module (or a module it imports) calls
    `setApply`.
  - To have the same keys on both threads, put the `setApply` call in a module of its own
    (`src/security/apply.ts`) and import it both from the setup and from the module of the
    isolated class; the apply then rebuilds its keys from the carried grants. Keep such an apply a
    function of the grants alone: it runs once per thread, each time on the same grants.
  - `subjectLoad.setApply` has no use in a worker: `@LoadSubject` is main-thread-only there.

## Classes loaded after the start

The start checks above (the provider and its hooks, `@Authenticate` and `@LoadPermissions` in the
chain, the ACR levels, the schemes, the gates, the record reads, `@Authorize` on reads) run over
every class loaded at start. A lazy class (`@Lazy()` of `@leyyo/core`: a controller, a listener, a
worker, a subscriber, a job) loads later, on its first use, so the start never saw it. Each check
therefore runs again over the classes of every unit loaded after the start (`catalog.onLoaded` of
`@leyyo/core`), when its files are imported and before any of its classes is created or called:

| Key                                     | A late class that                                                                               |
| --------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `leyyo.security.auth.no-authentication` | has a rule on the caller (not one tagged `secures-itself`) without `@Authenticate` in its chain |
| `leyyo.security.auth.no-grants`         | has such a rule without `@LoadPermissions` in its chain                                         |
| `leyyo.security.provider.none`          | uses a security decorator while no provider is attached                                         |
| `leyyo.security.provider.missing-hook`  | uses a decorator whose method the provider does not override                                    |
| `leyyo.security.token.unknown-acr`      | names an ACR level `SECURITY_ACR_LEVELS` does not have                                          |
| `leyyo.security.auth.unknown-scheme`    | names a scheme the provider does not have in `@Authenticate`                                    |
| `leyyo.security.record.no-applier`      | has `@AuthorizeQuery` or `@AuthorizeRecord` without an applier                                  |
| `leyyo.security.policy.authorize-write` | has `@Authorize` on an endpoint that writes                                                     |
| `leyyo.security.gate.unknown`           | names a gate in `@Gate` that is not registered                                                  |

A class that fails one fails closed: the load of its unit fails with the `DeveloperError` of the
check, its own key kept, and is logged at `error` with it; nothing of the unit is created, so the
class never serves (security-t214, security-t216). The caller sees the failure of a lazy load: a lazy controller answers that call
with the hidden 500 (`leyyo.core.InternalError`; the check's key is in the log line `a lazy
controller could not be loaded`), a lazy listener fails that try of its message, a lazy job that
run. The next use loads and checks again; fix the class (or the chain: `@Authenticate` and
`@LoadPermissions` on the app, the class or the method) and deploy. `LEYYO_LAZY=off` loads every
lazy class before the start, so the tests find such a class at start, as an eager one.

The app's pipeline was checked at start and is not checked again. One limit remains: a module
imported with a plain `import()` after the start, outside the catalog, is not checked.
