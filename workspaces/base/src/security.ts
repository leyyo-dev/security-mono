/**
 * Security middleware: the mechanism only. How a credential is read and verified comes from the
 * schemes (`authSchemes`, e.g. a JWT package); where permissions come from is plugged in
 * centrally as a callback (`registry.get(LoadPermissions).setCallback(...)`), e.g. by an IAM
 * package. All of them are
 * checks that run before the input pipeline, in a fixed order (`after`): authentication, then
 * the claim checks, then loading permissions, then the permission, role and group rules (a rule
 * waits only for what it reads).
 */

import type { PERMISSIONS } from '@leyyo/core';
import {
  AUTH_CLAIMS,
  builtin,
  defineCheck,
  DeveloperError,
  ForbiddenError,
  GROUPS,
  registry,
  ROLES,
  UnauthorizedError,
  type CheckFailure,
  type HandlerContext,
} from '@leyyo/core';
import { authSchemes } from './auth-schemes.ts';
import { securityMiddleware } from './stereotypes.ts';
import { permissionEvaluation, resourceOf } from './permission-evaluation.ts';
import { isAcceptedMachine } from './token-checks.ts';

/**
 * Contexts with a caller: incoming work that can carry credentials.
 * @internal
 */
export const SECURED_CONTEXTS = ['http', 'graphql', 'ws', 'grpc', 'event'];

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
  if (typeof value === 'string') {
    return claim === 'scope' ? value.split(' ').filter((v) => v !== '') : [value];
  }
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

const anyOf = (have: readonly string[], wanted: readonly string[]): boolean =>
  wanted.some((w) => have.includes(w));

const authenticateDef = builtin('leyyo.security.Authenticate', () =>
  securityMiddleware(
    defineCheck<readonly string[] | undefined>({
      fqn: 'leyyo.security.Authenticate',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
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
      // The schemes decide; an application may still set its own callback once.
      defaultCallback: (ctx: HandlerContext, names: readonly string[] | undefined) =>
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

const checkIssuerDef = builtin('leyyo.security.CheckIssuer', () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: 'leyyo.security.CheckIssuer',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      after: [Authenticate],
      failure: UNAUTHENTICATED,
      validate: nonEmpty('CheckIssuer'),
      defaultCallback: (ctx: HandlerContext, issuers: readonly string[]) =>
        anyOf(claimValues(ctx, 'iss'), issuers),
    }),
  ),
);
/** The `iss` claim must be one of the issuers; 401 otherwise. */
export const CheckIssuer = checkIssuerDef.factory((...issuers: string[]) =>
  checkIssuerDef.decorate(issuers),
);

const checkAudienceDef = builtin('leyyo.security.CheckAudience', () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: 'leyyo.security.CheckAudience',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      after: [Authenticate],
      failure: UNAUTHENTICATED,
      validate: nonEmpty('CheckAudience'),
      defaultCallback: (ctx: HandlerContext, audiences: readonly string[]) =>
        anyOf(claimValues(ctx, 'aud'), audiences),
    }),
  ),
);
/** The `aud` claim (a string or a list) must contain one of the audiences; 401 otherwise. */
export const CheckAudience = checkAudienceDef.factory((...audiences: string[]) =>
  checkAudienceDef.decorate(audiences),
);

const requireScopeDef = builtin('leyyo.security.RequireScope', () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: 'leyyo.security.RequireScope',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      repeat: 'multiple',
      after: [Authenticate],
      failure: FORBIDDEN,
      validate: nonEmpty('RequireScope'),
      defaultCallback: (ctx: HandlerContext, scopes: readonly string[]) =>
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

const loadPermissionsDef = builtin('leyyo.security.LoadPermissions', () =>
  securityMiddleware(
    defineCheck({
      fqn: 'leyyo.security.LoadPermissions',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      after: [Authenticate],
      failure: FORBIDDEN,
    }),
  ),
);
/**
 * Loads what IAM grants the caller into `PERMISSIONS` and `ROLES`;
 * `false` answers 403, a thrown error (IAM down) passes as it is. Its callback must be set by the
 * application and should cache.
 */
export const LoadPermissions = loadPermissionsDef.factory(() => loadPermissionsDef.decorate());

function listRule(
  name: string,
  list: typeof PERMISSIONS,
  isDeny: boolean,
  after: typeof LoadPermissions,
) {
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
        defaultCallback: (ctx: HandlerContext, values: readonly string[]) => {
          if (!isDeny && isAcceptedMachine(ctx)) {
            return true;
          }
          const matches = anyOf(ctx.find(list) ?? [], values);
          return isDeny ? !matches : matches;
        },
      }),
    ),
  );
  return def.factory((...values: string[]) => def.decorate(values));
}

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
        defaultCallback: (ctx: HandlerContext, values: readonly string[]) => {
          if (!isDeny && isAcceptedMachine(ctx)) {
            return true;
          }
          const resource = resourceOf(ctx.host);
          const matches = values.some((v) => permissionEvaluation.allows(v, resource, ctx));
          return isDeny ? !matches : matches;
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
 * the service (`gateway:<action>` in `gateway-service`), checked at start. `permissionEvaluation`
 * decides.
 */
export const HasPermission = permissionRule('HasPermission', false);
/** None of the permissions may be held; a deny always wins. 403 otherwise. */
export const DenyPermission = permissionRule('DenyPermission', true);
/**
 * One of the IAM roles is needed (or); stacked decorators must all pass (and). 403 otherwise.
 * Prefer `@HasPermission`: a role is only a bundle of permissions.
 */
export const HasRole = listRule('HasRole', ROLES, false, LoadPermissions);
/** None of the IAM roles may be held; a deny always wins. 403 otherwise. */
export const DenyRole = listRule('DenyRole', ROLES, true, LoadPermissions);
/**
 * One of the user groups is needed (or); stacked decorators must all pass (and). 403 otherwise.
 * Groups come with the permissions (`@LoadPermissions`), never from the token by default.
 */
export const HasGroup = listRule('HasGroup', GROUPS, false, LoadPermissions);
/** None of the user groups may be held; a deny always wins. 403 otherwise. */
export const DenyGroup = listRule('DenyGroup', GROUPS, true, LoadPermissions);

const publicDef = builtin('leyyo.security.Public', () =>
  registry.define({
    fqn: 'leyyo.security.Public',
    targets: ['class', 'method'],
    // `opens-security`: the handler compiler of leyyo/core drops the security middleware by it.
    tags: ['security', 'opens-security'],
  }),
);
/**
 * Opens an endpoint: on a method it drops the security middleware of the app and the class, on
 * a class that of the app. Security decorators written below it still apply.
 */
export const Public = publicDef.factory(() => publicDef.decorate());
