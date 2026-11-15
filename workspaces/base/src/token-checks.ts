import {
  AUTH_CLAIMS,
  builtin,
  config,
  DeveloperError,
  registry,
  type HandlerContext,
} from '@leyyo/core';
import { SecurityConfig } from './config/security.config.ts';

/** The checks of the token that are not claim comparisons, and what decides them. */
export interface TokenChecks {
  /**
   * Whether the claims are of a machine (a client with no user): by default, a `sub` equal to
   * `azp` / `client_id`, or no `sub` when `SECURITY_IS_SUBLESS_MACHINE` is on (off by default). A
   * product may set another test, once.
   * @throws {DeveloperError} `leyyo.security.token.machine-test-set` when one is set.
   */
  useMachineTest(test: (claims: Readonly<Record<string, unknown>>) => boolean): void;
  /** Whether the claims are of a machine. */
  isMachine(claims: Readonly<Record<string, unknown>>): boolean;
  /**
   * Verifies the proof of a bound token (a DPoP proof, the client certificate of mTLS), for
   * `@RequireBoundToken`, which needs one: a `cnf` claim alone proves nothing, since anyone who
   * holds the token can send it.
   * @throws {DeveloperError} `leyyo.security.token.binding-verifier-set` when one is set.
   */
  useBindingVerifier(
    verify: (ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>) => boolean,
  ): void;
  /** Whether a binding verifier is set. */
  readonly hasBindingVerifier: boolean;
  /**
   * Whether the proof of a bound token holds.
   * @throws {DeveloperError} `leyyo.security.token.no-binding-verifier` when no verifier is set.
   */
  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean;
  /** Back to the defaults. Only for tests. */
  $testReset(): void;
}

class TokenChecksImpl implements TokenChecks {
  private _machine: ((claims: Readonly<Record<string, unknown>>) => boolean) | undefined;
  private _binding:
    ((ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>) => boolean) | undefined;

  useMachineTest(test: (claims: Readonly<Record<string, unknown>>) => boolean): void {
    if (this._machine !== undefined) {
      throw this._set('machine-test', 'useMachineTest');
    }
    this._machine = test;
  }

  isMachine(claims: Readonly<Record<string, unknown>>): boolean {
    if (this._machine !== undefined) {
      return this._machine(claims);
    }
    const sub = claims['sub'];
    if (sub === undefined) {
      return config.isLoaded && config.get(SecurityConfig).isSublessMachine;
    }
    const client = claims['azp'] ?? claims['client_id'];
    return client !== undefined && sub === client;
  }

  useBindingVerifier(
    verify: (ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>) => boolean,
  ): void {
    if (this._binding !== undefined) {
      throw this._set('binding-verifier', 'useBindingVerifier');
    }
    this._binding = verify;
  }

  get hasBindingVerifier(): boolean {
    return this._binding !== undefined;
  }

  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean {
    if (this._binding === undefined) {
      throw noBindingVerifier(ctx.host.name);
    }
    return this._binding(ctx, cnf);
  }

  $testReset(): void {
    this._machine = undefined;
    this._binding = undefined;
  }

  private _set(what: string, method: string): DeveloperError {
    return new DeveloperError(
      `leyyo.security.token.${what}-set`,
      `tokenChecks.${method} is set already`,
      {
        hint: 'One test decides it for the whole process, so the routes never disagree.',
        fix: `Keep one tokenChecks.${method}(...), in the startup code or in one security package.`,
      },
    );
  }
}

/**
 * `@RequireBoundToken` without a binding verifier: nothing would prove the caller holds the key.
 * @internal
 */
export function noBindingVerifier(where: string): DeveloperError {
  return new DeveloperError(
    'leyyo.security.token.no-binding-verifier',
    `${where} requires a bound token, but no binding verifier is set`,
    {
      where,
      hint: 'A cnf claim only says to which key the token is bound; the proof (a DPoP proof, the client certificate of mTLS) shows the caller holds it. Without a verifier a stolen token would pass.',
      fix: 'Set the verifier once at startup: tokenChecks.useBindingVerifier((ctx, cnf) => ...), from the package of your proof (DPoP, mTLS).',
    },
  );
}

/** The token checks of the process. */
export const tokenChecks: TokenChecks = new TokenChecksImpl();

const allowM2mDef = builtin('leyyo.security.AllowM2m', () =>
  registry.define({
    fqn: 'leyyo.security.AllowM2m',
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
 * Whether the route accepts machine tokens and the call has one.
 * @internal
 */
export function isAcceptedMachine(ctx: HandlerContext): boolean {
  const marks = registry.decoratorsOf(ctx.host, { def: allowM2mDef });
  const isAllowed = marks.some((e) => e.member === undefined || e.member === ctx.member);
  return isAllowed && isMachineCall(ctx);
}
