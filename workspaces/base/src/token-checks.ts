import { AUTH_CLAIMS, builtin, config, registry, type HandlerContext } from '@leyyo/core';
import { SecurityConfig } from './config/security.config.ts';
import { securityArea } from './security-area.ts';
import { SecurityProvider } from './security-provider.ts';
import { FQN } from './leyyo/namespace.ts';

/**
 * The checks of the token that are not claim comparisons; the security provider decides them
 * (`isMachine`, `verifyBinding`).
 */
export interface TokenChecks {
  /** Whether the claims are of a machine: `isMachine` of the provider, its default without one. */
  isMachine(claims: Readonly<Record<string, unknown>>): boolean;
  /**
   * Whether the proof of a bound token holds: `verifyBinding` of the provider.
   * @throws {DeveloperError} `leyyo.security.provider.none`, `leyyo.security.provider.missing-hook`
   * when nothing verifies it.
   */
  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean;
}

class TokenChecksImpl implements TokenChecks {
  isMachine(claims: Readonly<Record<string, unknown>>): boolean {
    const security = securityArea.find();
    return security === undefined
      ? SecurityProvider.prototype.isMachine(claims)
      : security.isMachine(claims);
  }

  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean {
    return securityArea.get(ctx.host.name).verifyBinding(ctx, cnf);
  }
}

/** The token checks of the process. */
export const tokenChecks: TokenChecks = new TokenChecksImpl();

const allowM2mDef = builtin(FQN.of('AllowM2m'), () =>
  registry.define({
    fqn: FQN.of('AllowM2m'),
    targets: ['class', 'method'],
    tags: ['security'],
  }),
);
/**
 * Accepts machine tokens: a machine token passes the permission, role and group rules of the
 * route (a service calling it has no user's rights); a user token still goes through them. A call
 * without claims (not authenticated) is never a machine token, so it never passes them this way.
 */
export const AllowM2m = allowM2mDef.factory(() => allowM2mDef.decorate(undefined));

/**
 * Whether the call has a machine token. A call without claims (not authenticated) is never a
 * machine: no claims is no token at all, not a token without a user.
 * @internal
 */
export function isMachineCall(ctx: HandlerContext): boolean {
  const claims = ctx.find(AUTH_CLAIMS);
  return claims !== undefined && tokenChecks.isMachine(claims);
}

/**
 * Whether a service of `SECURITY_TRUSTED_ACTORS` made the call for its user: the `sub` of the
 * outermost `act` claim of the verified token (an exchanged one) is in the list. The actors nested
 * in it are earlier ones and decide nothing.
 * @see RFC 8693 4.1
 * @internal
 */
export function isTrustedActor(ctx: HandlerContext): boolean {
  const act = ctx.find(AUTH_CLAIMS)?.['act'];
  if (typeof act !== 'object' || act === null || !config.isLoaded) {
    return false;
  }
  const actor = (act as Readonly<Record<string, unknown>>)['sub'];
  return (
    typeof actor === 'string' &&
    actor !== '' &&
    config.get(SecurityConfig).trustedActors.includes(actor)
  );
}

/**
 * Whether the route accepts machine tokens and the call has one.
 * @internal
 */
export function isAcceptedMachine(ctx: HandlerContext): boolean {
  const marks = registry.decoratorsOf(ctx.host, { def: allowM2mDef });
  const isAllowed = marks.some((e) => e.member === undefined || e.member === ctx.member);
  return isAllowed && isMachineCall(ctx);
}
