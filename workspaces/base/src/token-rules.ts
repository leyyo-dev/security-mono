import {
  AUTH_CLAIMS,
  builtin,
  config,
  defineCheck,
  DeveloperError,
  lifecycleExtensions,
  ErrorDef,
  ForbiddenError,
  registry,
  type HandlerContext,
} from '@leyyo/core';
import { securityMiddleware } from './stereotypes.ts';
import { SecurityConfig } from './config/security.config.ts';
import { Authenticate, FORBIDDEN, SECURED_CONTEXTS } from './security.ts';
import { AllowM2m, isMachineCall, noBindingVerifier, tokenChecks } from './token-checks.ts';
import { claimTexts } from './claim-texts.ts';

/** The families of the token checks, for `@SkipTokenCheck`. */
export type TokenCheckFamily =
  | 'audience'
  | 'client'
  | 'machine'
  | 'delegation'
  | 'acr'
  | 'amr'
  | 'auth-time'
  | 'bound'
  | 'authorization-details';

/** The token was not made for this service. */
@ErrorDef({
  message: 'The token is not meant for this service',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AudienceNotAllowedError',
})
export class AudienceNotAllowedError extends ForbiddenError {}
/** The client the token was issued to is not one this route accepts. */
@ErrorDef({
  message: 'This client is not allowed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.ClientNotAllowedError',
})
export class ClientNotAllowedError extends ForbiddenError {}
/** A machine token (no user) where the route needs a user. */
@ErrorDef({
  message: 'A signed-in user is needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.MachineTokenDeniedError',
})
export class MachineTokenDeniedError extends ForbiddenError {}
/** A user's token where the route takes only machine tokens (a service calling it). */
@ErrorDef({
  message: 'Only a service may call this',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.UserTokenDeniedError',
})
export class UserTokenDeniedError extends ForbiddenError {}
/** The token was got on behalf of someone (`act`) where the route refuses it. */
@ErrorDef({
  message: 'Acting on behalf of another is not allowed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.DelegationDeniedError',
})
export class DelegationDeniedError extends ForbiddenError {}
/** The authentication level (`acr`) is lower than the route needs. */
@ErrorDef({
  message: 'A stronger sign-in is needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthLevelTooLowError',
})
export class AuthLevelTooLowError extends ForbiddenError {}
/** None of the sign-in methods (`amr`) the route needs. */
@ErrorDef({
  message: 'Sign in with one of {{methods}}',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthMethodRequiredError',
})
export class AuthMethodRequiredError extends ForbiddenError {}
/** The sign-in (`auth_time`) is older than the route allows. */
@ErrorDef({
  message: 'Sign in again',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthTooOldError',
})
export class AuthTooOldError extends ForbiddenError {}
/** The token is not bound to a key of the client (`cnf`). */
@ErrorDef({
  message: "A token bound to the client's key is needed",
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.TokenNotBoundError',
})
export class TokenNotBoundError extends ForbiddenError {}
/** The token has no authorization details (`authorization_details`) of the type the route needs. */
@ErrorDef({
  message: 'Authorization details of type {{type}} are needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthorizationDetailsRequiredError',
})
export class AuthorizationDetailsRequiredError extends ForbiddenError {}

const skipDef = builtin('leyyo.security.SkipTokenCheck', () =>
  registry.define<readonly TokenCheckFamily[]>({
    fqn: 'leyyo.security.SkipTokenCheck',
    targets: ['method'],
    repeat: 'multiple',
    tags: ['security'],
  }),
);

/** Cancels the token checks of these families of the class (and the app) on this method. */
export const SkipTokenCheck = skipDef.factory((...families: TokenCheckFamily[]) =>
  skipDef.decorate(families),
);

function isSkipped(ctx: HandlerContext, family: TokenCheckFamily): boolean {
  return registry
    .decoratorsOf(ctx.host, { def: skipDef, member: ctx.member })
    .some((e) => (e.options as readonly TokenCheckFamily[]).includes(family));
}

function claimsOf(ctx: HandlerContext): Readonly<Record<string, unknown>> {
  return ctx.find(AUTH_CLAIMS) ?? {};
}

function settings(): SecurityConfig {
  return config.isLoaded ? config.get(SecurityConfig) : new SecurityConfig();
}

function tokenCheck<O>(
  name: string,
  family: TokenCheckFamily,
  decide: (ctx: HandlerContext, claims: Readonly<Record<string, unknown>>, options: O) => void,
  validate?: (options: O) => void,
) {
  return builtin(`leyyo.security.${name}`, () =>
    securityMiddleware(
      defineCheck<O>({
        fqn: `leyyo.security.${name}`,
        contexts: SECURED_CONTEXTS,
        tags: ['security'],
        repeat: 'multiple',
        after: [Authenticate],
        failure: FORBIDDEN,
        ...(validate === undefined ? {} : { validate }),
        defaultCallback: (ctx: HandlerContext, options: O) => {
          if (!isSkipped(ctx, family)) {
            decide(ctx, claimsOf(ctx), options);
          }
          return true;
        },
      }),
    ),
  );
}

const allowOwnAudienceDef = tokenCheck<undefined>(
  'AllowOwnAudience',
  'audience',
  (_ctx, claims) => {
    const own = settings().resourceId;
    if (own === '' || !claimTexts.of(claims['aud']).includes(own)) {
      throw new AudienceNotAllowedError();
    }
  },
);
/** The token's `aud` names this service (`SECURITY_RESOURCE_ID`); 403 otherwise. */
export const AllowOwnAudience = allowOwnAudienceDef.factory(() =>
  allowOwnAudienceDef.decorate(undefined),
);

const allowClientDef = tokenCheck<readonly string[]>(
  'AllowClient',
  'client',
  (_ctx, claims, clients) => {
    const client = claimTexts.of(claims['azp'] ?? claims['client_id'])[0];
    if (client === undefined || !clients.includes(client)) {
      throw new ClientNotAllowedError();
    }
  },
  (clients) => {
    if (clients.length === 0) {
      throw new DeveloperError('leyyo.security.token.no-clients', '@AllowClient needs a client', {
        hint: 'The rule compares the client of the token with the clients it lists.',
        fix: "List the clients: @AllowClient('web', 'mobile').",
      });
    }
  },
);
/** The client of the token (`azp`, else `client_id`) is one of these; 403 otherwise. */
export const AllowClient = allowClientDef.factory((...clients: string[]) =>
  allowClientDef.decorate(clients),
);

const denyM2mDef = tokenCheck<undefined>('DenyM2m', 'machine', (_ctx, claims) => {
  if (tokenChecks.isMachine(claims)) {
    throw new MachineTokenDeniedError();
  }
});
/** A machine token (no user) is refused: the route needs a user. 403 otherwise. */
export const DenyM2m = denyM2mDef.factory(() => denyM2mDef.decorate(undefined));

const requireM2mDef = tokenCheck<undefined>('RequireM2m', 'machine', (ctx) => {
  // A call without claims is not authenticated, so it is no machine.
  if (!isMachineCall(ctx)) {
    throw new UserTokenDeniedError();
  }
});
/**
 * Only a machine token (a service, no user) is accepted; a user's token, and a call without
 * claims, is refused with `UserTokenDeniedError` (403), whatever it is granted. The opposite of `@DenyM2m`; it does not
 * skip the permission rules, as `@AllowM2m` does.
 */
export const RequireM2m = requireM2mDef.factory(() => requireM2mDef.decorate(undefined));

const denyDelegationDef = tokenCheck<undefined>('DenyDelegation', 'delegation', (_ctx, claims) => {
  if (claims['act'] !== undefined) {
    throw new DelegationDeniedError();
  }
});
/** A token got on behalf of someone (`act`, RFC 8693) is refused. 403 otherwise. */
export const DenyDelegation = denyDelegationDef.factory(() =>
  denyDelegationDef.decorate(undefined),
);

/**
 * The rank of a required level in `SECURITY_ACR_LEVELS`; a level not in the list is a mistake of
 * the code or the config, never a level everyone reaches.
 */
function acrRankOf(level: string, levels: readonly string[]): number {
  const rank = levels.indexOf(level);
  if (rank < 0) {
    throw new DeveloperError(
      'leyyo.security.token.unknown-acr',
      `@RequireAcr('${level}') names a level that SECURITY_ACR_LEVELS does not have`,
      {
        level,
        levels: [...levels],
        hint: 'The rule compares the acr of the token with the rank of the level in SECURITY_ACR_LEVELS; an unknown level has no rank, so the route refuses every call.',
        fix: `Use one of ${levels.join(', ')} in @RequireAcr, or add ${level} to SECURITY_ACR_LEVELS (weakest first).`,
      },
    );
  }
  return rank;
}

const requireAcrDef = tokenCheck<string>(
  'RequireAcr',
  'acr',
  (_ctx, claims, level) => {
    const levels = settings().acrLevels;
    const needed = acrRankOf(level, levels);
    const given = levels.indexOf(claimTexts.of(claims['acr'])[0] ?? '');
    if (given < 0 || given < needed) {
      throw new AuthLevelTooLowError({ needed: level });
    }
  },
  (level) => {
    if (level.trim() === '') {
      throw new DeveloperError('leyyo.security.token.no-acr', '@RequireAcr needs a level', {
        hint: 'The rule compares the acr of the token with a level of SECURITY_ACR_LEVELS.',
        fix: "Give the level: @RequireAcr('high').",
      });
    }
    // Known now only when the config is loaded; at start and on every call otherwise.
    if (config.isLoaded) {
      acrRankOf(level, settings().acrLevels);
    }
  },
);
/**
 * The sign-in level (`acr`) is at least `level` in `SECURITY_ACR_LEVELS`; 403 otherwise. A level
 * the list does not have is a `DeveloperError` (`leyyo.security.token.unknown-acr`): when the
 * decorator runs if the config is loaded, else at start, else on the call (500); never a pass.
 */
export const RequireAcr = requireAcrDef.factory((level: string) => requireAcrDef.decorate(level));

const requireAmrDef = tokenCheck<readonly string[]>(
  'RequireAmr',
  'amr',
  (_ctx, claims, methods) => {
    const given = claimTexts.of(claims['amr']);
    if (!methods.some((m) => given.includes(m))) {
      throw new AuthMethodRequiredError({ methods: methods.join(',') });
    }
  },
  (methods) => {
    if (methods.length === 0) {
      throw new DeveloperError('leyyo.security.token.no-amr', '@RequireAmr needs a method', {
        hint: 'The rule needs one of the sign-in methods it lists (RFC 8176: mfa, hwk, otp, ...).',
        fix: "List the methods: @RequireAmr('mfa', 'hwk').",
      });
    }
  },
);
/** One of the sign-in methods (`amr`, RFC 8176: `mfa`, `hwk`, `otp`, ...) was used; 403 otherwise. */
export const RequireAmr = requireAmrDef.factory((...methods: string[]) =>
  requireAmrDef.decorate(methods),
);

const maxAuthAgeDef = tokenCheck<number>(
  'MaxAuthAge',
  'auth-time',
  (_ctx, claims, seconds) => {
    const at = claims['auth_time'];
    if (typeof at !== 'number' || Date.now() / 1000 - at > seconds) {
      throw new AuthTooOldError({ maxSeconds: seconds });
    }
  },
  (seconds) => {
    if (!Number.isInteger(seconds) || seconds <= 0) {
      throw new DeveloperError(
        'leyyo.security.token.invalid-age',
        '@MaxAuthAge needs positive seconds',
        {
          hint: 'The rule allows a sign-in at most this many seconds old.',
          fix: 'Give whole seconds: @MaxAuthAge(300).',
        },
      );
    }
  },
);
/** The sign-in (`auth_time`) is at most `seconds` old (RFC 9470 step-up); 403 otherwise. */
export const MaxAuthAge = maxAuthAgeDef.factory((seconds: number) =>
  maxAuthAgeDef.decorate(seconds),
);

const requireBoundDef = tokenCheck<undefined>('RequireBoundToken', 'bound', (ctx, claims) => {
  const cnf = claims['cnf'];
  const isBound =
    typeof cnf === 'object' &&
    cnf !== null &&
    ('jkt' in cnf || 'x5t#S256' in cnf) &&
    tokenChecks.verifyBinding(ctx, cnf);
  if (!isBound) {
    throw new TokenNotBoundError();
  }
});
/**
 * The token is bound to a key of the client (`cnf`: DPoP `jkt`, RFC 9449, or mTLS `x5t#S256`, RFC
 * 8705), and its proof holds (`tokenChecks.useBindingVerifier`); 403 otherwise. The verifier is
 * required: without one the route fails at start, and a call that still reaches the check fails
 * with a `DeveloperError` (`leyyo.security.token.no-binding-verifier`), never a pass.
 */
export const RequireBoundToken = requireBoundDef.factory(() => requireBoundDef.decorate(undefined));

const requireDetailsDef = tokenCheck<string>(
  'RequireAuthorizationDetails',
  'authorization-details',
  (_ctx, claims, type) => {
    const details = claims['authorization_details'];
    const has =
      Array.isArray(details) &&
      details.some(
        (d) => typeof d === 'object' && d !== null && (d as { type?: unknown }).type === type,
      );
    if (!has) {
      throw new AuthorizationDetailsRequiredError({ type });
    }
  },
  (type) => {
    if (type.trim() === '') {
      throw new DeveloperError(
        'leyyo.security.token.no-type',
        '@RequireAuthorizationDetails needs a type',
        {
          hint: 'The rule needs an entry of this type in authorization_details (RFC 9396).',
          fix: "Give the type: @RequireAuthorizationDetails('payment_initiation').",
        },
      );
    }
  },
);
/** The token has `authorization_details` (RFC 9396) of this type; 403 otherwise. */
export const RequireAuthorizationDetails = requireDetailsDef.factory((type: string) =>
  requireDetailsDef.decorate(type),
);

// A machine token has no user's sign-in, so a route cannot accept it and ask for one.
registry.get(AllowM2m).conflicts(RequireAcr, RequireAmr, MaxAuthAge);
// Only machines and only users exclude each other; a machine has no sign-in to check either.
registry.get(RequireM2m).conflicts(DenyM2m, RequireAcr, RequireAmr, MaxAuthAge);

// At start the config is loaded: every level of `@RequireAcr` must be one of SECURITY_ACR_LEVELS.
lifecycleExtensions.add({
  name: 'leyyo.security.RequireAcr',
  attach: () => {
    const levels = settings().acrLevels;
    for (const cls of registry.classesBy(requireAcrDef)) {
      for (const entry of registry.decoratorsOf(cls, { def: requireAcrDef })) {
        acrRankOf(entry.options as string, levels);
      }
    }
    return () => undefined;
  },
});

// At start: a route that requires a bound token needs the verifier of its proof.
lifecycleExtensions.add({
  name: 'leyyo.security.RequireBoundToken',
  attach: () => {
    const [cls] = registry.classesBy(requireBoundDef);
    if (cls !== undefined && !tokenChecks.hasBindingVerifier) {
      throw noBindingVerifier(cls.name);
    }
    return () => undefined;
  },
});
