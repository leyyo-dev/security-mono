import { AUTH_CLAIMS, CALL_REQUEST, DeveloperError, type HandlerContext } from '@leyyo/core';
import { caller, CallerSettings } from '@leyyo/caller';
import { CredentialsInvalidError, type AuthScheme } from '@leyyo/security';
import { BasicAuthConfig } from './config/basic-auth.config.ts';

/** Who a user and a password belong to, as the verifier of the application answers. */
export interface BasicIdentity {
  /** The user; written to `caller.userId` and, without `claims`, to `sub`. */
  readonly userId: string;
  /** The claims the rules read (`@HasRole` needs `@LoadPermissions`, these are claims only). */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** Checks a user and a password; `undefined` when they are wrong. */
export type BasicVerifier = (
  user: string,
  password: string,
  ctx: HandlerContext,
) => BasicIdentity | undefined | Promise<BasicIdentity | undefined>;

/** Builds the `basic` scheme, given to the security provider: `.security({ schemes: { 'basic': ... } })`. */
export interface BasicAuth {
  /** Settings in code, over `SECURITY_BASIC_*`. */
  readonly settings: CallerSettings<BasicAuthConfig>;
  /**
   * The `basic` scheme with the verifier of the application, for `.security({ schemes: { basic:
   * basicAuth.scheme(...) } })` of the security provider. A wrong or malformed credential fails
   * with `CredentialsInvalidError` (401); the password is never kept or logged.
   * @throws {DeveloperError} `leyyo.security.basic.no-verifier` without a verifier.
   */
  scheme(verify: BasicVerifier): AuthScheme;
}

class BasicAuthImpl implements BasicAuth {
  readonly settings = new CallerSettings(BasicAuthConfig);

  scheme(verify: BasicVerifier): AuthScheme {
    if (typeof verify !== 'function') {
      throw new DeveloperError(
        'leyyo.security.basic.no-verifier',
        'basicAuth.scheme needs a verifier',
        {
          hint: 'Only the application knows its users and how their passwords are kept.',
          fix: 'Pass a verifier: basicAuth.scheme(async (user, password) => ({ userId: user })).',
        },
      );
    }
    return {
      extract: (ctx) => this._extract(ctx),
      verify: (credential, ctx) => this._verify(credential, ctx, verify),
      challenge: () => this._challenge(),
      document: () => ({ type: 'http', scheme: 'basic' }),
    };
  }

  /** `Basic realm="...", charset="UTF-8"`, the realm quoted. */
  private _challenge(): string {
    const realm = (this.settings.current?.realm ?? 'api').replace(/["\\]/g, '\\$&');
    return `Basic realm="${realm}", charset="UTF-8"`;
  }

  private _extract(ctx: HandlerContext): string | undefined {
    const settings = this.settings.current;
    const header =
      settings === undefined
        ? undefined
        : ctx.find(CALL_REQUEST)?.headers[settings.header.toLowerCase()];
    const [scheme, value, ...rest] = (header ?? '').trim().split(/\s+/);
    return scheme?.toLowerCase() === 'basic' && value !== undefined && rest.length === 0
      ? value
      : undefined;
  }

  private async _verify(
    credential: string,
    ctx: HandlerContext,
    verify: BasicVerifier,
  ): Promise<void> {
    const decoded = Buffer.from(credential, 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    if (colon <= 0) {
      throw new CredentialsInvalidError();
    }
    const identity = await verify(decoded.slice(0, colon), decoded.slice(colon + 1), ctx);
    if (identity === undefined) {
      throw new CredentialsInvalidError();
    }
    ctx.set(AUTH_CLAIMS, identity.claims ?? { sub: identity.userId });
    caller.set('userId', identity.userId);
  }
}

/** The `basic` scheme. */
export const basicAuth: BasicAuth = new BasicAuthImpl();
