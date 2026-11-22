import {
  AUTH_SCHEME,
  DeveloperError,
  lifecycleExtensions,
  pipeline,
  registry,
  type HandlerContext,
} from '@leyyo/core';
import { MultipleCredentialsError } from './errors/multiple-credentials.error.ts';
import { securityArea } from './security-area.ts';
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
}

/**
 * How `@Authenticate` uses the schemes of the attached security provider.
 * @internal
 */
export interface AuthSchemes {
  /**
   * Authenticates the call with the first scheme whose credential it carries: `false` when it
   * carries none (401), the scheme's error when the credential is invalid; an invalid credential
   * never falls through to the next scheme. No names: the provider's `defaultSchemes`.
   * @throws {MultipleCredentialsError} when it carries credentials of several schemes.
   * @throws {DeveloperError} `leyyo.security.auth.unknown-scheme` for a name without a scheme,
   * `leyyo.security.provider.none` without a provider.
   */
  authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean>;
  /**
   * Checks every `@Authenticate` of the registry and of the app's pipeline against the schemes of
   * the provider, at start (a lifecycle extension calls it).
   * @throws {DeveloperError} `leyyo.security.provider.none`, `leyyo.security.auth.unknown-scheme`.
   */
  verify(): void;
}

const AUTHENTICATE = 'leyyo.security.Authenticate';

class AuthSchemesImpl implements AuthSchemes {
  async authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean> {
    const security = securityArea.get(ctx.host.name);
    const found: [string, AuthScheme, string][] = [];
    for (const name of names.length === 0 ? security.defaultSchemes : names) {
      const scheme = this._get(security, name, ctx.host.name);
      const credential = scheme.extract(ctx);
      if (credential !== undefined) {
        found.push([name, scheme, credential]);
      }
    }
    const first = found[0];
    if (first === undefined) {
      return false;
    }
    if (found.length > 1) {
      throw new MultipleCredentialsError({ schemes: found.map(([n]) => n).join(',') });
    }
    const [name, scheme, credential] = first;
    await scheme.verify(credential, ctx);
    ctx.set(AUTH_SCHEME, name);
    return true;
  }

  verify(): void {
    const def = registry.get(AUTHENTICATE);
    securityArea.requireProvider(def, 'Authenticate');
    const security = securityArea.find();
    if (security === undefined) {
      return;
    }
    const check = (names: readonly string[] | undefined, where: string): void => {
      for (const name of names === undefined || names.length === 0
        ? security.defaultSchemes
        : names) {
        this._get(security, name, where);
      }
    };
    if (pipeline.middleware.some((m) => m.def === def)) {
      check(undefined, 'pipeline');
    }
    for (const cls of registry.classesBy(def)) {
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
    return () => undefined;
  },
});
