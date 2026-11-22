import {
  AUTH_CLAIMS,
  CALL_REQUEST,
  DeveloperError,
  logger,
  type HandlerContext,
} from '@leyyo/core';
import { caller, CallerSettings } from '@leyyo/caller';
import { CredentialsInvalidError, type AuthScheme } from '@leyyo/security';
import { ApiKeyAuthConfig } from './config/api-key-auth.config.ts';

const log = logger.named('leyyo.security.ApiKeyAuth');

/** Who a key belongs to, as the verifier of the application answers. */
export interface ApiKeyIdentity {
  /** The client of the key; written to `caller.clientId` and, without `claims`, to `azp`. */
  readonly clientId: string;
  /** The user the key acts for, if any; written to `caller.userId` and `sub`. */
  readonly userId?: string;
  /** The claims the rules read. */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** Checks a key; `undefined` when it is unknown, revoked or expired. */
export type ApiKeyVerifier = (
  key: string,
  ctx: HandlerContext,
) => ApiKeyIdentity | undefined | Promise<ApiKeyIdentity | undefined>;

/** Builds the `api-key` scheme, given to the security provider: `.security({ schemes: { 'api-key': ... } })`. */
export interface ApiKeyAuth {
  /** Settings in code, over `SECURITY_API_KEY_*`. */
  readonly settings: CallerSettings<ApiKeyAuthConfig>;
  /**
   * The `api-key` scheme with the verifier of the application, for `.security({ schemes: {
   * 'api-key': apiKeyAuth.scheme(...) } })` of the security provider. A wrong key fails with
   * `CredentialsInvalidError` (401); the key is never kept or logged.
   * @throws {DeveloperError} `leyyo.security.api-key.no-verifier` without a verifier.
   */
  scheme(verify: ApiKeyVerifier): AuthScheme;
}

class ApiKeyAuthImpl implements ApiKeyAuth {
  readonly settings = new CallerSettings(ApiKeyAuthConfig);

  scheme(verify: ApiKeyVerifier): AuthScheme {
    if (typeof verify !== 'function') {
      throw new DeveloperError(
        'leyyo.security.api-key.no-verifier',
        'apiKeyAuth.scheme needs a verifier',
        {
          hint: 'Only the application knows its keys and how they are kept (hashed, never in clear).',
          fix: 'Pass a verifier: apiKeyAuth.scheme(async (key) => ({ clientId: "partner-a" })).',
        },
      );
    }
    if (this.settings.current?.query === true) {
      log.warn('api keys are taken from the query; they end up in access logs', {
        parameter: 'apiKey',
      });
    }
    return {
      extract: (ctx) => this._extract(ctx),
      verify: (key, ctx) => this._verify(key, ctx, verify),
    };
  }

  private _extract(ctx: HandlerContext): string | undefined {
    const settings = this.settings.current;
    const request = ctx.find(CALL_REQUEST);
    if (settings === undefined || request === undefined) {
      return undefined;
    }
    const header = request.headers[settings.header.toLowerCase()]?.trim();
    if (header !== undefined && header !== '') {
      return header;
    }
    if (!settings.query) {
      return undefined;
    }
    const value = request.query['apiKey'];
    const text = (typeof value === 'string' ? value : value?.[0])?.trim();
    return text === undefined || text === '' ? undefined : text;
  }

  private async _verify(key: string, ctx: HandlerContext, verify: ApiKeyVerifier): Promise<void> {
    const identity = await verify(key, ctx);
    if (identity === undefined) {
      throw new CredentialsInvalidError();
    }
    ctx.set(
      AUTH_CLAIMS,
      identity.claims ?? {
        azp: identity.clientId,
        ...(identity.userId === undefined ? {} : { sub: identity.userId }),
      },
    );
    caller.set('clientId', identity.clientId);
    if (identity.userId !== undefined) {
      caller.set('userId', identity.userId);
    }
  }
}

/** The `api-key` scheme. */
export const apiKeyAuth: ApiKeyAuth = new ApiKeyAuthImpl();
