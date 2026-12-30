import {
  AUTH_CLAIMS,
  CALL_REQUEST,
  CommonConfig,
  config,
  DeveloperError,
  logger,
  requestTls,
  type HandlerContext,
} from '@leyyo/core';
import { callerWriter, CallerSettings } from '@leyyo/caller';
import {
  CredentialsInvalidError,
  PlainTextCredentialsError,
  type AuthScheme,
} from '@leyyo/security';
import { BasicAuthConfig } from './config/basic-auth.config.ts';
import { FQN } from './leyyo/namespace.ts';

/** Who a user and a password belong to, as the verifier of the application answers. */
export interface BasicIdentity {
  /** The user; written to `caller.userId` and, without `claims`, to `sub`. */
  readonly userId: string;
  /** The organization (tenant) of the user, if any; written to `caller.tenantId`. */
  readonly tenantId?: string;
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
   * with `CredentialsInvalidError` (401); the password is never kept or logged. Credentials that
   * came over plain HTTP (`requestTls` of `@leyyo/core`, a trusted proxy's scheme included) are
   * refused before they are checked, with `PlainTextCredentialsError` (403), unless
   * `plainTextReason` is set or the process runs on a developer machine (`IS_LOCAL`), where one
   * warning is written instead (security-7).
   * @throws {DeveloperError} `leyyo.security.basic.no-verifier` without a verifier.
   */
  scheme(verify: BasicVerifier): AuthScheme;
}

const log = logger.named(FQN.of('BasicAuth'));

class BasicAuthImpl implements BasicAuth {
  readonly settings = new CallerSettings(BasicAuthConfig);
  /** Whether the warning of credentials in plain text was written (once per process). */
  private _isPlainTextWarned = false;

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

  /**
   * Refuses credentials that came over plain HTTP: Basic sends the password readable, so only TLS
   * keeps it from anyone on the way (RFC 7617 4). An unknown scheme (a transport that cannot tell)
   * passes.
   * @see RFC 7617 4
   */
  private _checkTransport(ctx: HandlerContext): void {
    const request = ctx.find(CALL_REQUEST);
    if (request === undefined || requestTls.of(request) !== false) {
      return;
    }
    const reason = this.settings.current?.plainTextReason?.trim();
    const isLocal = config.isLoaded && config.get(CommonConfig).isLocal;
    if (reason === undefined || reason === '') {
      if (!isLocal) {
        throw new PlainTextCredentialsError({ scheme: 'basic' });
      }
    }
    if (!this._isPlainTextWarned) {
      this._isPlainTextWarned = true;
      log.warn('basic credentials came over plain HTTP', {
        reason: reason === undefined || reason === '' ? 'a developer machine (IS_LOCAL)' : reason,
        fix: 'Serve the API over HTTPS, or behind a trusted proxy that states the scheme (X-Forwarded-Proto, @leyyo/caller-ip).',
      });
    }
  }

  private async _verify(
    credential: string,
    ctx: HandlerContext,
    verify: BasicVerifier,
  ): Promise<void> {
    this._checkTransport(ctx);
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
    // Also what the user does not say: nothing of a credential before it stays (security-t422).
    callerWriter.identify({
      userId: identity.userId,
      clientId: undefined,
      actorId: undefined,
      tenantId: identity.tenantId,
    });
  }
}

/** The `basic` scheme. */
export const basicAuth: BasicAuth = new BasicAuthImpl();
