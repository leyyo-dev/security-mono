import {
  AUTH_SCHEME,
  catalog,
  DeveloperError,
  BaseError,
  errorHeaders,
  UnauthorizedError,
  lifecycleExtensions,
  pipeline,
  propagation,
  registry,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { MultipleCredentialsError } from './errors/multiple-credentials.error.ts';
import { CarriedSecurityProvider } from './carried-security.ts';
import { securityArea } from './security-area.ts';
import { isMachineCall } from './token-checks.ts';
import type { SecurityProvider } from './security-provider.ts';

/** One way a caller proves who it is: a JWT, a user and a password, an API key, ... */
export interface AuthScheme {
  /**
   * The credential of the call in this scheme (the token, the header value, ...), or `undefined`
   * when the call carries none; reads only, never verifies.
   */
  extract(ctx: HandlerContext): string | undefined;
  /**
   * Verifies the credential and writes what it proves (`AUTH_CLAIMS`, `AUTH_TOKEN`, the caller's
   * values); throws the scheme's error (401) when it cannot be accepted.
   */
  verify(credential: string, ctx: HandlerContext): void | Promise<void>;
  /**
   * The challenge of the scheme in `WWW-Authenticate` (`Bearer`, `Basic realm="api",
   * charset="UTF-8"`), sent with every 401 of `@Authenticate` among the challenges of the schemes
   * it tried; `undefined` (or left out) for a scheme without a standard one, such as an API key.
   * @see RFC 9110 11.6.1
   */
  challenge?(): string | undefined;
}

/**
 * How `@Authenticate` uses the schemes of the attached security provider.
 * @internal
 */
export interface AuthSchemes {
  /**
   * Authenticates the call with the first scheme whose credential it carries: `UnauthorizedError`
   * (401) when it carries none, the scheme's error when the credential is invalid; an invalid
   * credential never falls through to the next scheme. A machine token (`isMachine` of the
   * provider) takes the `baggage` of the call (`propagation.trustCaller` of `@leyyo/core`). Every 401 carries `WWW-Authenticate` with
   * the challenges of the schemes tried (`errorHeaders`). No names: the provider's `defaultSchemes`.
   * @throws {UnauthorizedError} when the call carries no credential of the schemes.
   * @throws {MultipleCredentialsError} when it carries credentials of several schemes.
   * @throws {DeveloperError} `leyyo.security.auth.unknown-scheme` for a name without a scheme,
   * `leyyo.security.provider.none` without a provider.
   */
  authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean>;
  /**
   * Whether the call carries a credential of one of the schemes (none: the provider's
   * `defaultSchemes`); reads only, never verifies. `false` without a provider.
   */
  isPresent(ctx: HandlerContext, names: readonly string[]): boolean;
  /**
   * Checks every `@Authenticate` of the registry and of the app's pipeline against the schemes of
   * the provider, at start (a lifecycle extension calls it); with `classes`, those of the classes
   * only (a unit loaded after the start, `catalog.onLoaded`).
   * @throws {DeveloperError} `leyyo.security.provider.none`, `leyyo.security.auth.unknown-scheme`.
   */
  verify(classes?: readonly AnyClass[]): void;
}

const AUTHENTICATE = 'leyyo.security.Authenticate';

class AuthSchemesImpl implements AuthSchemes {
  async authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean> {
    const security = securityArea.get(ctx.host.name);
    if (security instanceof CarriedSecurityProvider) {
      // An isolated worker: the main thread verified the caller before it started.
      return security.authenticateCarried(ctx, names);
    }
    const found: [string, AuthScheme, string][] = [];
    const tried = names.length === 0 ? security.defaultSchemes : names;
    for (const name of tried) {
      const scheme = this._get(security, name, ctx.host.name);
      const credential = scheme.extract(ctx);
      if (credential !== undefined) {
        found.push([name, scheme, credential]);
      }
    }
    const first = found[0];
    if (first === undefined) {
      // The same error as the check's own failure (`false`), with the challenges of the schemes.
      throw this._challenged(new UnauthorizedError({ middleware: AUTHENTICATE }), security, tried);
    }
    if (found.length > 1) {
      throw new MultipleCredentialsError({ schemes: found.map(([n]) => n).join(',') });
    }
    const [name, scheme, credential] = first;
    try {
      await scheme.verify(credential, ctx);
    } catch (e) {
      // A refused credential (401) asks again in the schemes of the route.
      throw e instanceof BaseError && e.params['$status'] === 401
        ? this._challenged(e, security, tried)
        : e;
    }
    ctx.set(AUTH_SCHEME, name);
    if (isMachineCall(ctx)) {
      // A service's token (the one @RequireM2m accepts): the baggage of its call is taken, whatever
      // the network; a user's token or none leaves it out (common-1777).
      propagation.trustCaller();
    }
    return true;
  }

  isPresent(ctx: HandlerContext, names: readonly string[]): boolean {
    const security = securityArea.find();
    // In an isolated worker the credentials stayed on the main thread.
    if (security === undefined || security instanceof CarriedSecurityProvider) {
      return false;
    }
    const tried = names.length === 0 ? security.defaultSchemes : names;
    return tried.some((n) => this._get(security, n, ctx.host.name).extract(ctx) !== undefined);
  }

  /** `error` with `WWW-Authenticate` of the schemes tried, when any of them has a challenge. */
  private _challenged<E extends object>(
    error: E,
    security: SecurityProvider,
    names: readonly string[],
  ): E {
    const challenges = names
      .map((n) => security.schemeMap.get(n)?.challenge?.())
      .filter((c): c is string => c !== undefined && c !== '');
    return challenges.length === 0
      ? error
      : errorHeaders.set(error, { 'WWW-Authenticate': challenges.join(', ') });
  }

  verify(classes?: readonly AnyClass[]): void {
    const def = registry.get(AUTHENTICATE);
    securityArea.requireProvider(def, 'Authenticate', classes);
    const security = securityArea.find();
    // The schemes are the main thread's, checked there at its start.
    if (security === undefined || security instanceof CarriedSecurityProvider) {
      return;
    }
    const check = (names: readonly string[] | undefined, where: string): void => {
      for (const name of names === undefined || names.length === 0
        ? security.defaultSchemes
        : names) {
        this._get(security, name, where);
      }
    };
    if (classes === undefined && pipeline.middleware.some((m) => m.def === def)) {
      check(undefined, 'pipeline');
    }
    for (const cls of securityArea.classesOf(def, classes)) {
      for (const entry of registry.decoratorsOf(cls, { def })) {
        check(entry.options as readonly string[] | undefined, cls.name);
      }
    }
  }

  private _get(security: SecurityProvider, name: string, where: string): AuthScheme {
    const scheme = security.schemeMap.get(name);
    if (scheme === undefined) {
      throw new DeveloperError('leyyo.security.auth.unknown-scheme', `No scheme is named ${name}`, {
        scheme: name,
        where,
        provider: security.label,
        known: [...security.schemeMap.keys()],
        hint: 'A scheme comes from the security provider (jwt of JwtSecurityProvider) or from .security({ schemes }) of its setup (basicAuth.scheme(...), apiKeyAuth.scheme(...)).',
        fix: `Give the scheme to the provider: .security({ schemes: { '${name}': ... } }), or correct the name in @Authenticate or defaultSchemes.`,
      });
    }
    return scheme;
  }
}

/**
 * The authentication of the process.
 * @internal
 */
export const authSchemes: AuthSchemes = new AuthSchemesImpl();

lifecycleExtensions.add({
  name: 'leyyo.security.auth-schemes',
  attach: () => {
    authSchemes.verify();
    // The classes of a unit loaded after the start are checked before they serve.
    return catalog.onLoaded(({ classes }) => {
      authSchemes.verify(classes);
    });
  },
});
