import {
  AUTH_SCHEME,
  BadRequestError,
  UnauthorizedError,
  DeveloperError,
  ErrorDef,
  lifecycleExtensions,
  registry,
  testResets,
  type HandlerContext,
} from '@leyyo/core';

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

/** The call carries credentials of more than one scheme. 400. */
@ErrorDef({
  message: 'Send the credentials of one scheme only',
  status: 400,
  group: 'security',
  fqn: 'leyyo.security.MultipleCredentialsError',
})
export class MultipleCredentialsError extends BadRequestError {}

/**
 * A credential of a scheme (a user and a password, an API key) is malformed or wrong; never
 * says which part. 401.
 */
@ErrorDef({
  message: 'The credentials are not valid',
  group: 'security',
  fqn: 'leyyo.security.CredentialsInvalidError',
})
export class CredentialsInvalidError extends UnauthorizedError {}

/** The schemes `@Authenticate` chooses from. */
export interface AuthSchemes {
  /**
   * Adds a scheme by its name (`jwt`, `basic`, `api-key`, ...), once at startup; the scheme
   * packages call it from their `install`.
   * @throws {DeveloperError} `leyyo.security.auth.scheme-set` when the name is taken.
   */
  register(name: string, scheme: AuthScheme): void;
  /** Whether a scheme has the name. */
  has(name: string): boolean;
  /** The schemes of a bare `@Authenticate()`; `['jwt']` until `useDefaults` sets others. */
  readonly defaults: readonly string[];
  /**
   * Sets the schemes of a bare `@Authenticate()`, once at startup.
   * @throws {DeveloperError} `leyyo.security.auth.no-scheme` for an empty list.
   */
  useDefaults(...names: string[]): void;
  /**
   * Authenticates the call with the first scheme whose credential it carries: `false` when it
   * carries none (401), the scheme's error when the credential is invalid; an invalid credential
   * never falls through to the next scheme.
   * @throws {MultipleCredentialsError} when it carries credentials of several schemes.
   * @throws {DeveloperError} `leyyo.security.auth.unknown-scheme` for a name without a scheme.
   */
  authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean>;
  /**
   * Checks every `@Authenticate` of the registry against the schemes, at start (a lifecycle
   * extension calls it). Skipped while no scheme is registered: the app set its own callback.
   * @throws {DeveloperError} `leyyo.security.auth.unknown-scheme`.
   */
  verify(): void;
  /** Forgets the schemes and the defaults. Only for tests. */
  $testReset(): void;
}

const AUTHENTICATE = 'leyyo.security.Authenticate';

class AuthSchemesImpl implements AuthSchemes {
  private readonly _schemes = new Map<string, AuthScheme>();
  private _defaults: readonly string[] = ['jwt'];

  constructor() {
    testResets.register('leyyo.security.auth-schemes', () => {
      this.$testReset();
    });
  }

  get defaults(): readonly string[] {
    return this._defaults;
  }

  register(name: string, scheme: AuthScheme): void {
    if (this._schemes.has(name)) {
      throw new DeveloperError(
        'leyyo.security.auth.scheme-set',
        `The scheme ${name} is registered already`,
        {
          scheme: name,
          hint: 'One name stands for one way of reading and verifying credentials.',
          fix: `Install the package of the ${name} scheme once, or register yours under another name.`,
        },
      );
    }
    this._schemes.set(name, scheme);
  }

  has(name: string): boolean {
    return this._schemes.has(name);
  }

  useDefaults(...names: string[]): void {
    if (names.length === 0) {
      throw new DeveloperError(
        'leyyo.security.auth.no-scheme',
        'authSchemes.useDefaults needs a scheme',
        {
          hint: 'A bare @Authenticate() uses these schemes; with none it could never authenticate.',
          fix: "Name the schemes: authSchemes.useDefaults('jwt', 'api-key').",
        },
      );
    }
    this._defaults = Object.freeze([...names]);
  }

  async authenticate(ctx: HandlerContext, names: readonly string[]): Promise<boolean> {
    const found: [string, AuthScheme, string][] = [];
    for (const name of names.length === 0 ? this._defaults : names) {
      const scheme = this._get(name, ctx.host.name);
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
    if (this._schemes.size === 0) {
      return;
    }
    const def = registry.get(AUTHENTICATE);
    for (const cls of registry.classesBy(def)) {
      for (const entry of registry.decoratorsOf(cls, { def })) {
        const names = entry.options as readonly string[] | undefined;
        for (const name of names === undefined || names.length === 0 ? this._defaults : names) {
          this._get(name, cls.name);
        }
      }
    }
  }

  $testReset(): void {
    this._schemes.clear();
    this._defaults = ['jwt'];
  }

  private _get(name: string, where: string): AuthScheme {
    const scheme = this._schemes.get(name);
    if (scheme === undefined) {
      throw new DeveloperError('leyyo.security.auth.unknown-scheme', `No scheme is named ${name}`, {
        scheme: name,
        where,
        known: [...this._schemes.keys()],
        hint: 'A scheme is registered by its package (jwtAuth.install(), basicAuth.install(...), apiKeyAuth.install(...)) or by authSchemes.register.',
        fix: `Install the package of ${name} at startup, or correct the name in @Authenticate.`,
      });
    }
    return scheme;
  }
}

/** The authentication schemes of the process. */
export const authSchemes: AuthSchemes = new AuthSchemesImpl();

lifecycleExtensions.add({
  name: 'leyyo.security.auth-schemes',
  attach: () => {
    authSchemes.verify();
    return () => undefined;
  },
});
