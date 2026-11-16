import { DeveloperError, HttpError, logger } from '@leyyo/core';
import { HttpClient } from '@leyyo/http';
import { retryTool, type RetryOptions } from '@leyyo/util-retry';
import {
  createLocalJWKSet,
  errors,
  type FlattenedJWSInput,
  type JSONWebKeySet,
  type JWSHeaderParameters,
  type JWTVerifyGetKey,
  type LocalJWKSet,
} from 'jose';
import { KeySetUnavailableError } from './errors/key-set-unavailable.error.ts';

const DECODER = new TextDecoder();

/** How a remote key set is kept. */
export interface RemoteKeySetOptions {
  /** Time limit of one fetch. */
  readonly timeoutMs: number;
  /** How long a fetched set is used before it is fetched again. */
  readonly cacheMaxAgeMs: number;
  /**
   * How long, after `cacheMaxAgeMs`, the last good set is still used while fetching it again
   * fails (the identity provider is down); after that a verification fails with 503.
   */
  readonly staleMaxAgeMs: number;
}

/** A token with an unknown `kid` fetches the set again at most this often (a key rotation). */
const COOLDOWN_MS = 30_000;
/**
 * The wait after failed fetches: 1 s, doubling with every failure in a row up to 60 s, spread by
 * ±20 % so the pods of a service do not all fetch again at once after an outage.
 */
const BACKOFF: RetryOptions = { times: 1, delayMs: 1_000, maxDelayMs: 60_000, jitter: 0.2 };

const log = () => logger.named('leyyo.security.jwt.RemoteKeySet');

/**
 * The key set of an identity provider, fetched from its URL and kept: the last good set is used
 * while a refresh fails (up to `staleMaxAgeMs` after it expired), failed refreshes back off
 * (1 s doubling up to 60 s, ±20 %, `@leyyo/util-retry`), and only one fetch runs at a time; the
 * calls waiting share it. A set that cannot be fetched or read (a status other than 200, no JSON,
 * no key set, a network error, the time limit) is a `KeySetUnavailableError` (503) when no usable
 * set is kept; so is a token whose `kid` the kept set lacks while the set cannot be fetched again
 * (a new key of a rotation during an outage), never a 401 the client would sign in anew for.
 * The set is fetched with `HttpClient` of `@leyyo/http`, through the `http-client` provider the
 * application attached; without one a verification fails with the `DeveloperError`
 * `leyyo.core.provider.missing` of `@leyyo/core`, never with a 503.
 */
export class RemoteKeySet {
  private readonly _url: URL;
  private readonly _options: RemoteKeySetOptions;
  private readonly _client: HttpClient;
  private _local: LocalJWKSet | undefined;
  private _fetchedAt = 0;
  private _failures = 0;
  private _retryAt = 0;
  private _pending: Promise<void> | undefined;

  /**
   * Keeps the key set of `url`.
   * @throws {DeveloperError} the checks of `HttpClient`, e.g.
   * `leyyo.http.client.credentials-in-base-url` for a URL with a user or a password.
   */
  constructor(url: URL, options: RemoteKeySetOptions) {
    this._url = url;
    this._options = options;
    // The query goes with every request; the address of the client has none.
    this._client = new HttpClient({
      name: 'jwks',
      baseUrl: `${url.origin}${url.pathname}`,
      timeoutMs: options.timeoutMs,
      // The identity provider is a third party: no token, no correlation id, no baggage.
      shouldSendToken: false,
      shouldSendCorrelationId: false,
      shouldPropagate: false,
    });
  }

  /** The key for a token, as `jwtVerify` of jose asks for it. */
  readonly getKey: JWTVerifyGetKey = (header, token) => this._getKey(header, token);

  private async _getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<CryptoKey> {
    if (this._local === undefined || this._age() >= this._options.cacheMaxAgeMs) {
      await this._refresh();
    }
    try {
      return await this._select(header, token);
    } catch (e) {
      // A new key of a rotation: fetch again, but not more often than the cooldown.
      if (!(e instanceof errors.JWKSNoMatchingKey) || this._age() < COOLDOWN_MS) {
        throw e;
      }
      await this._refresh();
      try {
        return await this._select(header, token);
      } catch (again) {
        // Not fetched again (the identity provider is down, or backing off): the key may be a new
        // one of the set it serves now, so the token cannot be judged.
        if (again instanceof errors.JWKSNoMatchingKey && this._age() >= COOLDOWN_MS) {
          throw new KeySetUnavailableError({
            reason: 'jwks-stale',
            jwksUrl: this._url.href,
            ...(header.kid === undefined ? {} : { kid: header.kid }),
          });
        }
        throw again;
      }
    }
  }

  private async _select(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<CryptoKey> {
    const local = this._local;
    if (local === undefined) {
      throw new KeySetUnavailableError({ reason: 'jwks-unavailable', jwksUrl: this._url.href });
    }
    return local(header, token);
  }

  private _age(): number {
    return Date.now() - this._fetchedAt;
  }

  /** Fetches the set again; keeps the last good one when that fails and it is not too old. */
  private async _refresh(): Promise<void> {
    const isUsable =
      this._local !== undefined &&
      this._age() < this._options.cacheMaxAgeMs + this._options.staleMaxAgeMs;
    if (this._pending === undefined && Date.now() < this._retryAt) {
      if (isUsable) {
        return;
      }
      throw new KeySetUnavailableError({ reason: 'jwks-backoff', jwksUrl: this._url.href });
    }
    try {
      this._pending ??= this._fetch().finally(() => {
        this._pending = undefined;
      });
      await this._pending;
    } catch (e) {
      if (!isUsable) {
        throw e;
      }
      log().warn('key set refresh failed; the last good set is used', e, {
        jwksUrl: this._url.href,
        ageMs: this._age(),
      });
    }
  }

  private async _fetch(): Promise<void> {
    try {
      const response = await this._client.get('', { query: this._query() });
      if (response.status !== 200) {
        throw new KeySetUnavailableError({
          reason: 'jwks-status',
          status: response.status,
          jwksUrl: this._url.href,
        });
      }
      // No JSON is a SyntaxError, no key set a JWKSInvalid: both mean the set cannot be read.
      this._local = createLocalJWKSet(this._jsonOf(response.body) as JSONWebKeySet);
    } catch (e) {
      // No http-client provider, or a mistake in the setup: the developer's to fix, not a 503.
      if (e instanceof DeveloperError) {
        throw e;
      }
      this._failures += 1;
      this._retryAt = Date.now() + retryTool.delayOf(BACKOFF, this._failures);
      throw this._unavailable(e);
    }
    this._fetchedAt = Date.now();
    this._failures = 0;
    this._retryAt = 0;
  }

  /** The query of the URL; a name given more than once keeps every value. */
  private _query(): Record<string, string[]> {
    const query: Record<string, string[]> = {};
    for (const [name, value] of this._url.searchParams) {
      (query[name] ??= []).push(value);
    }
    return query;
  }

  /** The body as JSON, whatever content type the identity provider gave it. */
  private _jsonOf(body: unknown): unknown {
    if (typeof body === 'string') {
      return JSON.parse(body);
    }
    if (body instanceof Uint8Array) {
      return JSON.parse(DECODER.decode(body));
    }
    return body;
  }

  /** The `KeySetUnavailableError` of a failed fetch: an error status, or anything else. */
  private _unavailable(e: unknown): KeySetUnavailableError {
    if (e instanceof KeySetUnavailableError) {
      return e;
    }
    if (e instanceof HttpError) {
      const status = e.params['status'];
      return KeySetUnavailableError.from(e, {
        reason: 'jwks-status',
        ...(typeof status === 'number' ? { status } : {}),
        jwksUrl: this._url.href,
      });
    }
    return KeySetUnavailableError.from(e, { reason: 'jwks-fetch', jwksUrl: this._url.href });
  }
}
