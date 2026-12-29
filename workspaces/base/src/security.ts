/**
 * Security middleware: the mechanism only. What decides comes from the security provider attached
 * by the application (`SecurityProvider`): the schemes of `@Authenticate`, the grants of
 * `@LoadPermissions`, the answers of the permission, role and group rules. Their callbacks are
 * fixed, so `setCallback` cannot replace them; how the grants are written into the call is
 * replaceable (`permissionLoad.setApply`). All of them are
 * checks that run before the input pipeline, in a fixed order (`after`): authentication, then
 * the claim checks, then loading permissions, then the permission, role and group rules (a rule
 * waits only for what it reads).
 */

import {
  AUTH_CLAIMS,
  AUTH_SCHEME,
  builtin,
  defineCheck,
  DeveloperError,
  catalog,
  ForbiddenError,
  lifecycleExtensions,
  logger,
  pipeline,
  registry,
  UnauthorizedError,
  type AnyClass,
  type CheckFailure,
  type HandlerContext,
  type DecoratorRef,
  type DecoratorFactory,
  type MiddlewareDef,
} from '@leyyo/core';
import { authSchemes } from './auth-schemes.ts';
import { securityArea } from './security-area.ts';
import { securityMiddleware } from './stereotypes.ts';
import { permissionEvaluation, resourceOf } from './permission-evaluation.ts';
import { isAcceptedMachine } from './token-checks.ts';
import { claimTexts } from './claim-texts.ts';
import { permissionLoad } from './permission-load.ts';
import { FQN } from './leyyo/namespace.ts';

// MQTT messages come from devices and other outside callers: their handlers run in an `mqtt`
// context (leyyo/mqtt-mono). Newer @leyyo/core lists it among its built-in contexts; adding it again
// changes nothing, and an older core needs it before the middleware below names it.
registry.defineContext('mqtt');
// The tools of an MCP server (`@leyyo/llm-mcp` of leyyo/llm-mono) run in an `mcp` context: an
// agent calls them with the credentials of its user. That package defines the context too; who
// loads first does not matter, a second definition changes nothing.
registry.defineContext('mcp');

/**
 * Contexts with a caller: incoming work that can carry credentials.
 * @internal
 */
export const SECURED_CONTEXTS = [
  'http',
  'graphql',
  'ws',
  'grpc',
  'mqtt',
  'mcp',
  'event',
  'queue',
  'delayed',
];

const UNAUTHENTICATED: CheckFailure = UnauthorizedError;
/** @internal */
export const FORBIDDEN: CheckFailure = ForbiddenError;

/** Refuses an empty value list: `@HasPermission()` means nothing. */
function nonEmpty(name: string) {
  return (values: readonly string[]): void => {
    if (values.length === 0) {
      throw new DeveloperError(
        'leyyo.security.auth.no-values',
        `@${name} needs at least one value`,
        {
          decorator: name,
          hint: 'The decorator checks the caller against the values it lists; with none it would refuse or allow everyone.',
          fix: `List the accepted values, at least one: @${name}('first') or @${name}('first', 'second').`,
        },
      );
    }
  };
}

function claimValues(ctx: HandlerContext, claim: string): readonly string[] {
  const value = ctx.find(AUTH_CLAIMS)?.[claim];
  return typeof value === 'string' && claim === 'scope'
    ? value.split(' ').filter((v) => v !== '')
    : claimTexts.of(value);
}

const anyOf = (have: readonly string[], wanted: readonly string[]): boolean =>
  wanted.some((w) => have.includes(w));

const authenticateDef = builtin(FQN.of('Authenticate'), () =>
  securityMiddleware(
    defineCheck<readonly string[] | undefined>({
      fqn: FQN.of('Authenticate'),
      contexts: SECURED_CONTEXTS,
      // `authenticates`: the HTTP server runs it on the main thread for an isolated route.
      tags: ['security', 'authenticates'],
      failure: UNAUTHENTICATED,
      validate: (names) => {
        if (names?.some((n) => n.trim() === '') === true) {
          throw new DeveloperError(
            'leyyo.security.auth.no-scheme',
            '@Authenticate needs scheme names',
            {
              hint: 'Each value names a scheme of authSchemes (jwt, basic, api-key, ...).',
              fix: "Name the schemes, or none for the defaults: @Authenticate('jwt', 'api-key') or @Authenticate().",
            },
          );
        }
      },
      // The schemes of the security provider decide.
      callback: (ctx: HandlerContext, names: readonly string[] | undefined) =>
        authSchemes.authenticate(ctx, names ?? []),
    }),
  ),
);
/**
 * Reads and verifies the caller's credentials in one of the schemes (`@Authenticate('jwt',
 * 'api-key')`; none: `authSchemes.defaults`, `['jwt']`) and writes `AUTH_SCHEME`, `AUTH_CLAIMS`,
 * ...; a call without a credential gets 401, one with credentials of two schemes 400.
 */
export const Authenticate = authenticateDef.factory((...schemes: string[]) =>
  authenticateDef.decorate(schemes),
);

const checkIssuerDef = builtin(FQN.of('CheckIssuer'), () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: FQN.of('CheckIssuer'),
      contexts: SECURED_CONTEXTS,
      // `checks-token`: it asks about the token, not who may call the route.
      tags: ['security', 'checks-token'],
      after: [Authenticate],
      failure: UNAUTHENTICATED,
      validate: nonEmpty('CheckIssuer'),
      callback: (ctx: HandlerContext, issuers: readonly string[]) =>
        anyOf(claimValues(ctx, 'iss'), issuers),
    }),
  ),
);
/** The `iss` claim must be one of the issuers; 401 otherwise. */
export const CheckIssuer = checkIssuerDef.factory((...issuers: string[]) =>
  checkIssuerDef.decorate(issuers),
);

const checkAudienceDef = builtin(FQN.of('CheckAudience'), () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: FQN.of('CheckAudience'),
      contexts: SECURED_CONTEXTS,
      // `checks-token`: it asks about the token, not who may call the route.
      tags: ['security', 'checks-token'],
      after: [Authenticate],
      failure: UNAUTHENTICATED,
      validate: nonEmpty('CheckAudience'),
      callback: (ctx: HandlerContext, audiences: readonly string[]) =>
        anyOf(claimValues(ctx, 'aud'), audiences),
    }),
  ),
);
/** The `aud` claim (a string or a list) must contain one of the audiences; 401 otherwise. */
export const CheckAudience = checkAudienceDef.factory((...audiences: string[]) =>
  checkAudienceDef.decorate(audiences),
);

const requireScopeDef = builtin(FQN.of('RequireScope'), () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: FQN.of('RequireScope'),
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      repeat: 'multiple',
      after: [Authenticate],
      failure: FORBIDDEN,
      validate: nonEmpty('RequireScope'),
      callback: (ctx: HandlerContext, scopes: readonly string[]) =>
        anyOf([...claimValues(ctx, 'scope'), ...claimValues(ctx, 'scp')], scopes),
    }),
  ),
);
/**
 * One of the OAuth2 scopes (`scope` claim, space separated, or `scp` list) must be granted;
 * stacked decorators must all pass. 403 otherwise.
 */
export const RequireScope = requireScopeDef.factory((...scopes: string[]) =>
  requireScopeDef.decorate(scopes),
);

const loadPermissionsDef = builtin(FQN.of('LoadPermissions'), () =>
  securityMiddleware(
    defineCheck({
      fqn: FQN.of('LoadPermissions'),
      contexts: SECURED_CONTEXTS,
      // `loads-grants`: the HTTP server runs it on the main thread for an isolated route.
      tags: ['security', 'loads-grants'],
      after: [Authenticate],
      failure: FORBIDDEN,
      callback: async (ctx: HandlerContext) => {
        const grants = await securityArea.get(ctx.host.name).loadPermissions(ctx);
        if (grants === false) {
          return false;
        }
        await permissionLoad.$leyyo.apply(ctx, grants);
        return true;
      },
    }),
  ),
);
/**
 * Loads what IAM grants the caller into `PERMISSIONS`, `ROLES` and `GROUPS`: `loadPermissions` of
 * the security provider answers (it should cache); `false` answers 403, a thrown error (IAM down)
 * passes as it is. A provider that does not answer it fails the start. The writing is replaceable:
 * `permissionLoad.setApply(...)`.
 */
export const LoadPermissions = loadPermissionsDef.factory(() => loadPermissionsDef.decorate());

/**
 * The role and group names of the application, declared once by declaration merging, so a name
 * that is not one of them in `@HasRole`, `@DenyRole`, `@HasGroup` or `@DenyGroup` does not compile:
 *
 * ```ts
 * declare module '@leyyo/security' {
 *   interface SecurityNames {
 *     roles: (typeof RoleItems)[number];
 *     groups: 'staff' | 'partners';
 *   }
 * }
 * ```
 *
 * Empty by default: every text is taken, as before. One of the two may be left out.
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type -- the application merges its names into it
export interface SecurityNames {}

/** A role name of `@HasRole` and `@DenyRole`: `SecurityNames['roles']`, any text without it. */
export type RoleName = SecurityNames extends { readonly roles: infer R extends string }
  ? R
  : string;

/** A group name of `@HasGroup` and `@DenyGroup`: `SecurityNames['groups']`, any text without it. */
export type GroupName = SecurityNames extends { readonly groups: infer G extends string }
  ? G
  : string;

/** Asks the provider whether the caller holds one of the names: has or deny, roles or groups. */
type ListQuestion = 'hasRole' | 'denyRole' | 'hasGroup' | 'denyGroup';

function listRule(name: string, question: ListQuestion, after: typeof LoadPermissions) {
  const isDeny = question.startsWith('deny');
  const def = builtin(`leyyo.security.${name}`, () =>
    securityMiddleware(
      defineCheck<readonly string[]>({
        fqn: `leyyo.security.${name}`,
        contexts: SECURED_CONTEXTS,
        tags: ['security'],
        repeat: 'multiple',
        after: [after],
        failure: FORBIDDEN,
        validate: nonEmpty(name),
        callback: (ctx: HandlerContext, values: readonly string[]) => {
          if (!isDeny && isAcceptedMachine(ctx)) {
            return true;
          }
          const matches = securityArea.get(ctx.host.name)[question](values, ctx);
          return isDeny ? !matches : matches;
        },
      }),
    ),
  );
  return def.factory((...values: string[]) => def.decorate(values));
}

/**
 * A rule of names: `@HasRole`, `@DenyRole`, `@HasGroup`, `@DenyGroup`. Written out, not inferred,
 * so the declarations keep `RoleName` and `GroupName` by name: inferred, they were `string` in
 * the published types (the package has no `SecurityNames` of its own), and an application's names
 * did not reach the rules (nvl-1032).
 */
export type NameRule<N extends string> = ((
  ...values: N[]
) => ReturnType<ReturnType<typeof listRule>>) &
  DecoratorFactory<MiddlewareDef<readonly string[], 'check'>>;

function permissionRule(name: string, isDeny: boolean) {
  const def = builtin(`leyyo.security.${name}`, () =>
    securityMiddleware(
      defineCheck<readonly string[]>({
        fqn: `leyyo.security.${name}`,
        contexts: SECURED_CONTEXTS,
        tags: ['security'],
        repeat: 'multiple',
        after: [LoadPermissions],
        failure: FORBIDDEN,
        // A `this:` permission needs the project group at start, not at the first call.
        validate: (values) => {
          nonEmpty(name)(values);
          values.forEach((v) => permissionEvaluation.resolve(v));
        },
        // `permissionEvaluation` decides, with the `@Resource` of the class.
        callback: (ctx: HandlerContext, values: readonly string[]) => {
          if (!isDeny && isAcceptedMachine(ctx)) {
            return true;
          }
          const resource = resourceOf(ctx.host);
          return isDeny
            ? !values.some((v) => permissionEvaluation.denies(v, resource, ctx))
            : values.some((v) => permissionEvaluation.allows(v, resource, ctx));
        },
      }),
    ),
  );
  return def.factory((...values: string[]) => def.decorate(values));
}

/**
 * One of the permissions is needed (or); stacked decorators must all pass (and). 403 otherwise.
 * Scopes add up: class and method rules both apply. Under `@Resource('voucher')` a value is an
 * action on it (`@HasPermission('confirm')`); `this:<action>` is an action on the project group of
 * the service (`gateway:<action>` in `gateway-service`), checked at start. `hasPermission` of the
 * security provider decides.
 */
export const HasPermission = permissionRule('HasPermission', false);
/** None of the permissions may be held; a deny always wins. 403 otherwise. */
export const DenyPermission = permissionRule('DenyPermission', true);
/**
 * One of the IAM roles is needed (or); stacked decorators must all pass (and). 403 otherwise.
 * Prefer `@HasPermission`: a role is only a bundle of permissions. The names are `RoleName`: those of
 * `SecurityNames['roles']` when the application declares them.
 */
export const HasRole: NameRule<RoleName> = listRule('HasRole', 'hasRole', LoadPermissions);
/** None of the IAM roles may be held; a deny always wins. 403 otherwise. */
export const DenyRole: NameRule<RoleName> = listRule('DenyRole', 'denyRole', LoadPermissions);
/**
 * One of the user groups is needed (or); stacked decorators must all pass (and). 403 otherwise.
 * Groups come with the permissions (`@LoadPermissions`), never from the token by default.
 */
export const HasGroup: NameRule<GroupName> = listRule('HasGroup', 'hasGroup', LoadPermissions);
/** None of the user groups may be held; a deny always wins. 403 otherwise. */
export const DenyGroup: NameRule<GroupName> = listRule('DenyGroup', 'denyGroup', LoadPermissions);

const publicDef = builtin(FQN.of('Public'), () =>
  registry.define({
    fqn: FQN.of('Public'),
    targets: ['class', 'method'],
    // `opens-security`: the handler compiler of leyyo/core drops the security middleware by it.
    tags: ['security', 'opens-security'],
  }),
);
/**
 * Opens an endpoint: on a method it drops the security middleware of the app and the class, on
 * a class that of the app. Security decorators written below it still apply. It means "no user
 * is needed", not "anyone may call": a rule tagged `secures-itself` (one that verifies the sender
 * by a signature, as `@Signed` or `@VerifyWebhook`) is never dropped, whatever level it was put
 * on (`@leyyo/core` 2.0.277 or later), so a route of a signed class stays signed.
 */
export const Public = publicDef.factory(() => publicDef.decorate());

const log = logger.named(FQN.of('ReadCaller'));

const readCallerDef = builtin(FQN.of('ReadCaller'), () =>
  securityMiddleware(
    defineCheck({
      fqn: FQN.of('ReadCaller'),
      contexts: SECURED_CONTEXTS,
      // Not tagged `security`: `@Public` must not drop it, it is what still reads the caller there.
      tags: ['reads-caller'],
      // Where the security middleware runs, it has read the caller already, and this does nothing.
      after: [Authenticate, LoadPermissions],
      failure: UNAUTHENTICATED,
      callback: async (ctx: HandlerContext) => {
        await readCaller(ctx);
        return true;
      },
    }),
  ),
);
/**
 * Reads the caller of a call that `@Authenticate` did not read: a `@Public` endpoint or GraphQL
 * operation the call still sends credentials to. It never refuses: no credential, or one the
 * schemes refuse, is a call without a caller. An accepted one writes what `@Authenticate` writes
 * (`AUTH_SCHEME`, `AUTH_CLAIMS`, ...) and, when the provider answers `loadPermissions`, the grants,
 * so the field rules (`@CanView`, ...) and `permissionCheck` see the caller's roles there too.
 * Added to the app's pipeline at the start (bootstrap stage); a runtime given a `PipelineSettings`
 * of its own adds it there: `settings.use(registry.get(ReadCaller))`.
 */
export const ReadCaller = readCallerDef.factory(() => readCallerDef.decorate());

/** The optional read of `ReadCaller`; a call the security middleware read is left as it is. */
async function readCaller(ctx: HandlerContext): Promise<void> {
  const security = securityArea.find();
  if (
    security === undefined ||
    ctx.find(AUTH_SCHEME) !== undefined ||
    !authSchemes.isPresent(ctx, [])
  ) {
    return;
  }
  try {
    await authSchemes.authenticate(ctx, []);
  } catch (e) {
    // A public endpoint answers anyone: a refused credential makes no caller, not a refusal.
    log.debug('credential of a public call refused; read without a caller', {
      target: `${ctx.host.name}.${ctx.member}`,
      error: e instanceof Error ? e.name : typeof e,
    });
    return;
  }
  if (!securityArea.answers(security, 'loadPermissions')) {
    return;
  }
  try {
    const grants = await security.loadPermissions(ctx);
    if (grants !== false) {
      await permissionLoad.$leyyo.apply(ctx, grants);
    }
  } catch (e) {
    // The call is public: IAM being down leaves the caller without grants, it fails nothing.
    log.warn('grants of a public call not loaded; read without them', e, {
      target: `${ctx.host.name}.${ctx.member}`,
    });
  }
}

/**
 * The tag of a rule that verifies the caller of its route by itself (`secures-itself`, read by
 * `securityNeeds` of `@leyyo/core`): the signature of a webhook is the credential of the call.
 */
const SECURES_ITSELF = 'secures-itself';

/**
 * The security rules that read the caller, so they need an authenticated one: every middleware
 * tagged `security` but `@Authenticate` itself, those that open security (`@Public`), the skips
 * (`@SkipClaim`, `@SkipTokenCheck`), the gates, which may hold on a public route too, and the
 * policies (`@LoadSubject`, `@Authorize`), whose subject the provider loads, and the rules that
 * secure the route by themselves (the tag `secures-itself` of `@leyyo/core`: `@VerifyWebhook` of
 * `@leyyo/webhook-receiver`, `@PaymentWebhook`, `@SmsReports`), which verify the sender of the call
 * by its signature and read no user: such a route has no user to authenticate.
 * A rule that reads no caller would otherwise count as security for a route that has none
 * (`leyyo.http.unsecured-route` of the HTTP server takes any security-tagged rule).
 */
function callerRules(): readonly DecoratorRef[] {
  const authenticate = registry.get(Authenticate);
  return registry.definitions({ tags: ['security'] }).filter(
    (d) =>
      d.category === 'middleware' &&
      d.fqn !== authenticate.fqn &&
      !d.tags.includes('opens-security') &&
      !d.tags.includes(SECURES_ITSELF) &&
      !d.fqn.startsWith('leyyo.security.Skip') &&
      d.fqn !== 'leyyo.security.Gate' &&
      d.fqn !== 'leyyo.security.GateHandler' &&
      // A policy loads its subject through the provider's loadSubject, not the claims.
      d.fqn !== 'leyyo.security.LoadSubject' &&
      d.fqn !== 'leyyo.security.Authorize',
  );
}

/**
 * Checks at start that every rule that reads the caller (`callerRules`) has `@Authenticate` in its chain,
 * as far as the chain is known here: the global `pipeline` (app), the class and the method, with
 * `@Public` dropping the app (on a class) or the app and the class (on a method). A rule on a
 * class needs `@Authenticate` on the class or the app. With `classes`, only those (a unit loaded
 * after the start).
 * @throws {DeveloperError} `leyyo.security.auth.no-authentication`.
 */
function verifyAuthentication(classes?: readonly AnyClass[]): void {
  const authenticate = registry.get(Authenticate);
  for (const rule of callerRules()) {
    for (const cls of securityArea.classesOf(rule, classes)) {
      for (const { member } of registry.decoratorsOf(cls, { def: rule })) {
        if (!chainHas(authenticate, cls, member)) {
          const where = member === undefined ? cls.name : `${cls.name}.${member}`;
          throw new DeveloperError(
            'leyyo.security.auth.no-authentication',
            `${where} checks the caller but does not authenticate the caller`,
            {
              where,
              rule: rule.fqn,
              hint: 'A rule on the caller (a permission, a claim, a scope, a policy) decides on what an authenticated caller is or holds; without @Authenticate in the chain an anonymous call reaches it, and the route counts as secured.',
              fix: isOwnRule(rule)
                ? `Put @Authenticate() on ${cls.name} (or on the method, under @Public), or add it for the app: pipeline.use(registry.get(Authenticate)).`
                : `Put @Authenticate() on ${cls.name} (or on the method, under @Public), or add it for the app: pipeline.use(registry.get(Authenticate)). When @${rule.fqn} verifies the caller by itself (a signature, a key of its own) and reads no authenticated user, its definition says so with the tag '${SECURES_ITSELF}' next to 'security': tags: ['security', '${SECURES_ITSELF}'].`,
            },
          );
        }
      }
    }
  }
}

/** Whether a rule is of this package: only a rule of another package may secure itself. */
function isOwnRule(rule: DecoratorRef): boolean {
  return rule.fqn.startsWith('leyyo.security.');
}

/**
 * Whether the chain of a rule on `member` of `cls` (`undefined`: on the class) holds `def`: on the
 * method, on the class, or in the global `pipeline` (app), with `@Public` dropping the app (on a
 * class) or the app and the class (on a method).
 */
function chainHas(
  def: DecoratorRef,
  cls: Parameters<typeof registry.decoratorsOf>[0],
  member: string | undefined,
): boolean {
  const opens = registry.get(Public);
  const has = (m: string | undefined): boolean =>
    registry.decoratorsOf(cls, { def }).some((e) => e.member === m);
  const isPublic = (m: string | undefined): boolean =>
    registry.decoratorsOf(cls, { def: opens }).some((e) => e.member === m);
  const isAppWide = pipeline.middleware.some((m) => m.def === def);
  const isClassCovered = has(undefined) || (isAppWide && !isPublic(undefined));
  return member === undefined
    ? isClassCovered
    : has(member) || (!isPublic(member) && isClassCovered);
}

/** The rules that read the grants `@LoadPermissions` writes. */
const GRANT_RULES = [
  'leyyo.security.HasPermission',
  'leyyo.security.DenyPermission',
  'leyyo.security.HasRole',
  'leyyo.security.DenyRole',
  'leyyo.security.HasGroup',
  'leyyo.security.DenyGroup',
];
/** The rules that read only `GROUPS`, which a scheme may write from the token. */
const GROUP_RULES = ['leyyo.security.HasGroup', 'leyyo.security.DenyGroup'];

/**
 * Checks at start that every permission, role and group rule has `@LoadPermissions` in its chain
 * (as `verifyAuthentication` reads the chain). Without it the grants are never loaded: a `Has*`
 * rule refuses everyone, a `Deny*` rule would let everyone through. The group rules need it only
 * when no scheme writes the groups from the token (`groupsFromToken` of the provider). With
 * `classes`, only those (a unit loaded after the start).
 * @throws {DeveloperError} `leyyo.security.auth.no-grants`.
 */
function verifyGrants(classes?: readonly AnyClass[]): void {
  const load = registry.get(LoadPermissions);
  const isGroupsFromToken = securityArea.find()?.groupsFromToken() === true;
  const rules = registry
    .definitions({ tags: ['security'] })
    .filter(
      (d) => GRANT_RULES.includes(d.fqn) && !(isGroupsFromToken && GROUP_RULES.includes(d.fqn)),
    );
  for (const rule of rules) {
    for (const cls of securityArea.classesOf(rule, classes)) {
      for (const { member } of registry.decoratorsOf(cls, { def: rule })) {
        if (!chainHas(load, cls, member)) {
          const where = member === undefined ? cls.name : `${cls.name}.${member}`;
          throw new DeveloperError(
            'leyyo.security.auth.no-grants',
            `${where} checks the caller's grants but does not load them`,
            {
              where,
              rule: rule.fqn,
              hint: 'Permissions, roles and groups are written by @LoadPermissions; without it in the chain a @Has* rule refuses every caller and a @Deny* rule lets every caller through.',
              fix: `Put @LoadPermissions() on ${cls.name} (or on the method), or add it for the app: pipeline.use(registry.get(LoadPermissions)).`,
            },
          );
        }
      }
    }
  }
}

// At start, and for the classes of every unit loaded later: a rule on the caller's grants never
// runs without authentication or without its grants loaded, and the grants come from a provider
// that answers them.
lifecycleExtensions.add({
  name: 'leyyo.security.Authenticate',
  // Before the bootstrap hooks, where the servers compile their handlers; after the app's own
  // `pipeline.use(...)` calls, so the security middleware of the app comes first.
  bootstrap: () => {
    const read = registry.get(ReadCaller);
    if (!pipeline.middleware.some((m) => m.def === read)) {
      pipeline.use(read);
    }
    return Promise.resolve();
  },
  attach: () => {
    const verify = (classes?: readonly AnyClass[]): void => {
      verifyAuthentication(classes);
      verifyGrants(classes);
      securityArea.requireHook(
        registry.get(LoadPermissions),
        'loadPermissions',
        'LoadPermissions',
        classes,
      );
    };
    verify();
    // A unit loaded after the start (a lazy controller, listener, job, ...) brings classes the
    // start never saw: they are checked before they serve, and one that fails fails the load.
    return catalog.onLoaded(({ classes }) => {
      verify(classes);
    });
  },
});
