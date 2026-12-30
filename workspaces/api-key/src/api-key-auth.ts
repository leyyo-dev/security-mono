import {
  AUTH_CLAIMS,
  CALL_REQUEST,
  DeveloperError,
  logger,
  type CallRequest,
  type HandlerContext,
} from '@leyyo/core';
import { callerWriter, CallerSettings } from '@leyyo/caller';
import { CredentialsInvalidError, type AuthScheme } from '@leyyo/security';
import { ApiKeyAuthConfig } from './config/api-key-auth.config.ts';
import { FQN } from './leyyo/namespace.ts';

const log = logger.named(FQN.of('ApiKeyAuth'));

/** Who a key belongs to, as the verifier of the application answers. */
export interface ApiKeyIdentity {
  /** The client of the key; written to `caller.clientId` and, without `claims`, to `azp`. */
  readonly clientId: string;
  /** The user the key acts for, if any; written to `caller.userId` and `sub`. */
  readonly userId?: string;
  /** The organization (tenant) of the key, if any; written to `caller.tenantId`. */
  readonly tenantId?: string;
  /** The claims the rules read. */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** Where a key is read: a header, a query parameter or a cookie, by its name (OpenAPI's `in`). */
export interface ApiKeySource {
  /** The part of the request. */
  readonly in: 'header' | 'query' | 'cookie';
  /** The header, parameter or cookie name; a header in any case. */
  readonly name: string;
}

/** Options of a scheme of its own (`apiKeyAuth.scheme(verify, { from })`). */
export interface ApiKeySchemeOptions {
  /**
   * Where the key is read, in order: the first source that holds one wins. The settings by
   * default (the `Api-Key` header, and the `apiKey` parameter with `query`). Give a scheme of its
   * own name to the routes that read it elsewhere: `.security({ schemes: { 'partner-key':
   * apiKeyAuth.scheme(verify, { from: [{ in: 'header', name: 'Partner-Key' }] }) } })` and
   * `@Authenticate('partner-key')`. A query source is warned about at start (access logs).
   */
  readonly from?: readonly ApiKeySource[];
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
   * `CredentialsInvalidError` (401); the key is never kept or logged. Its `document` is the
   * OpenAPI `apiKey` scheme of its first source, so the API documents show where it is read.
   * @throws {DeveloperError} `leyyo.security.api-key.no-verifier` without a verifier,
   * `leyyo.security.api-key.wrong-source` for a source without a name or of another part.
   */
  scheme(verify: ApiKeyVerifier, options?: ApiKeySchemeOptions): AuthScheme;
}

class ApiKeyAuthImpl implements ApiKeyAuth {
  readonly settings = new CallerSettings(ApiKeyAuthConfig);

  scheme(verify: ApiKeyVerifier, options: ApiKeySchemeOptions = {}): AuthScheme {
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
    const given = options.from;
    if (given !== undefined) {
      this._checkSources(given);
    }
    for (const source of given ?? this._sources()) {
      if (source.in === 'query') {
        log.warn('api keys are taken from the query; they end up in access logs', {
          parameter: source.name,
        });
      }
    }
    return {
      extract: (ctx) => this._extract(ctx, given ?? this._sources()),
      verify: (key, ctx) => this._verify(key, ctx, verify),
      document: () => {
        const first = (given ?? this._sources())[0];
        return first === undefined ? undefined : { type: 'apiKey', in: first.in, name: first.name };
      },
    };
  }

  /** The sources of the settings: the header, then the `apiKey` parameter with `query`. */
  private _sources(): readonly ApiKeySource[] {
    const settings = this.settings.current;
    if (settings === undefined) {
      return [];
    }
    return [
      { in: 'header', name: settings.header },
      ...(settings.query ? [{ in: 'query', name: 'apiKey' } as const] : []),
    ];
  }

  private _checkSources(sources: readonly ApiKeySource[]): void {
    const parts: readonly string[] = ['header', 'query', 'cookie'];
    const wrong = sources.find(
      (s) => !parts.includes(s.in) || typeof s.name !== 'string' || s.name.trim() === '',
    );
    if (sources.length === 0 || wrong !== undefined) {
      throw new DeveloperError(
        'leyyo.security.api-key.wrong-source',
        'apiKeyAuth.scheme needs sources with a part and a name',
        {
          hint: 'A key is read from a header, a query parameter or a cookie, by its name, as the apiKey scheme of OpenAPI says it.',
          fix: "Give at least one: apiKeyAuth.scheme(verify, { from: [{ in: 'header', name: 'Partner-Key' }] }).",
        },
      );
    }
  }

  private _extract(ctx: HandlerContext, sources: readonly ApiKeySource[]): string | undefined {
    const request = ctx.find(CALL_REQUEST);
    if (request === undefined) {
      return undefined;
    }
    for (const source of sources) {
      const text = this._read(request, source)?.trim();
      if (text !== undefined && text !== '') {
        return text;
      }
    }
    return undefined;
  }

  /** The raw value of a source in the request. */
  private _read(request: CallRequest, source: ApiKeySource): string | undefined {
    if (source.in === 'header') {
      return request.headers[source.name.toLowerCase()];
    }
    if (source.in === 'query') {
      const value = request.query[source.name];
      return typeof value === 'string' ? value : value?.[0];
    }
    for (const pair of (request.headers['cookie'] ?? '').split(';')) {
      const at = pair.indexOf('=');
      if (at > 0 && pair.slice(0, at).trim() === source.name) {
        const raw = pair.slice(at + 1).trim();
        try {
          return decodeURIComponent(raw);
        } catch {
          return raw;
        }
      }
    }
    return undefined;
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
    // Also what the key does not say: nothing of a credential before it stays (security-t421).
    callerWriter.identify({
      clientId: identity.clientId,
      userId: identity.userId,
      actorId: undefined,
      tenantId: identity.tenantId,
    });
  }
}

/** The `api-key` scheme. */
export const apiKeyAuth: ApiKeyAuth = new ApiKeyAuthImpl();
