import { AUTH_CLAIMS, builtin, DeveloperError, registry, type HandlerContext } from '@leyyo/core';

/** The checks of the token that are not claim comparisons, and what decides them. */
export interface TokenChecks {
  /**
   * Whether the claims are of a machine (a client with no user): by default, no `sub` or a `sub`
   * equal to `azp` / `client_id`. A product may set another test, once.
   * @throws {DeveloperError} `leyyo.security.token.machine-test-set` when one is set.
   */
  useMachineTest(test: (claims: Readonly<Record<string, unknown>>) => boolean): void;
  /** Whether the claims are of a machine. */
  isMachine(claims: Readonly<Record<string, unknown>>): boolean;
  /**
   * Verifies the proof of a bound token (a DPoP proof, the client certificate of mTLS); without
   * it `@RequireBoundToken` checks only that the token is bound (`cnf`).
   * @throws {DeveloperError} `leyyo.security.token.binding-verifier-set` when one is set.
   */
  useBindingVerifier(
    verify: (ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>) => boolean,
  ): void;
  /** Whether the proof of a bound token holds; `true` when no verifier is set. */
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
    const client = claims['azp'] ?? claims['client_id'];
    return sub === undefined || (client !== undefined && sub === client);
  }

  useBindingVerifier(
    verify: (ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>) => boolean,
  ): void {
    if (this._binding !== undefined) {
      throw this._set('binding-verifier', 'useBindingVerifier');
    }
    this._binding = verify;
  }

  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean {
    return this._binding?.(ctx, cnf) ?? true;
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
 * route (a service calling it has no user's rights); a user token still goes through them.
 */
export const AllowM2m = allowM2mDef.factory(() => allowM2mDef.decorate(undefined));

/**
 * Whether the route accepts machine tokens and the call has one.
 * @internal
 */
export function isAcceptedMachine(ctx: HandlerContext): boolean {
  const marks = registry.decoratorsOf(ctx.host, { def: allowM2mDef });
  const isAllowed = marks.some((e) => e.member === undefined || e.member === ctx.member);
  return isAllowed && tokenChecks.isMachine(ctx.find(AUTH_CLAIMS) ?? {});
}
